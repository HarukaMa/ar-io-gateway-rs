use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use parking_lot::Mutex;
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, sleep_until, timeout},
};

use crate::{
    Config, ContentCache, Gateway, MAX_JSON_BYTES, VerifiedRoot,
    database::{BlockStore, BundleScan, TagCacheStats},
    disk_cache::DiskCache,
    indexer::{TagPreInterner, index_bundle_content},
    require_bundle_tags,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
const MAX_JOBS: usize = 8;
pub(crate) const INDEX_WORKERS: usize = 6;
pub(crate) const CPU_JOBS: usize = 8;
// Each root can retain an ancestor parser plus one being checked at the depth limit.
// Keep capacity for verification and file I/O beyond those blocked parsers.
pub(crate) const BLOCKING_THREADS: usize = INDEX_WORKERS * (crate::MAX_BUNDLE_DEPTH + 1) + CPU_JOBS;
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
const TAG_CACHE_LOG_INTERVAL: Duration = Duration::from_secs(60);

struct WorkerStatus {
    chain: &'static str,
    bundles: &'static str,
    last_failure: Option<serde_json::Value>,
    download_sample: Option<(Instant, u64)>,
    download_rate: Option<f64>,
    live_scan_height: Option<u64>,
}

struct Admission {
    state: Mutex<AdmissionState>,
    max_bytes: usize,
    max_jobs: usize,
    max_scheduled_jobs: usize,
    max_scheduled_bytes: usize,
    changed: tokio::sync::Notify,
    last_indexed_at: AtomicU64,
    paused: AtomicBool,
    live_pending: AtomicBool,
    status: Mutex<WorkerStatus>,
    downloaded_bytes: Arc<AtomicU64>,
}

struct AdmissionState {
    ids: HashMap<[u8; 32], Arc<crate::profiling::Profile>>,
    scan_cursors: HashMap<[u8; 32], (u64, Option<Arc<BundleScan>>)>,
    bytes: usize,
    scheduled_bytes: usize,
    scheduled_jobs: usize,
    closed: bool,
}

impl Admission {
    fn new(max_bytes: usize, max_jobs: usize, request_headroom: bool) -> Arc<Self> {
        Arc::new(Self {
            status: Mutex::new(WorkerStatus {
                chain: "disabled",
                bundles: "idle",
                last_failure: None,
                download_sample: None,
                download_rate: None,
                live_scan_height: None,
            }),
            state: Mutex::new(AdmissionState {
                ids: HashMap::with_capacity(max_jobs),
                scan_cursors: HashMap::with_capacity(max_jobs),
                bytes: 0,
                scheduled_bytes: 0,
                closed: false,
                scheduled_jobs: 0,
            }),
            max_bytes,
            max_jobs,
            max_scheduled_jobs: if request_headroom {
                max_jobs - MAX_JOBS
            } else {
                max_jobs
            },
            max_scheduled_bytes: if request_headroom {
                max_bytes / 2
            } else {
                max_bytes
            },
            changed: tokio::sync::Notify::new(),
            last_indexed_at: AtomicU64::new(0),
            downloaded_bytes: Arc::new(AtomicU64::new(0)),
            paused: AtomicBool::new(false),
            live_pending: AtomicBool::new(false),
        })
    }

    fn reserve(self: &Arc<Self>, id: [u8; 32], bytes: usize) -> Option<Reservation> {
        self.reserve_inner(id, bytes, false)
    }

    fn reserve_inner(
        self: &Arc<Self>,
        id: [u8; 32],
        bytes: usize,
        scheduled: bool,
    ) -> Option<Reservation> {
        // Contention is backpressure too: HTTP never waits for the worker.
        let mut state = self.state.try_lock()?;
        if self.paused.load(Ordering::Relaxed)
            || state.closed
            || state.ids.len() == self.max_jobs
            || state.ids.contains_key(&id)
            || bytes > self.max_bytes - state.bytes
            || (scheduled && bytes > self.max_scheduled_bytes - state.scheduled_bytes)
            || (scheduled && state.scheduled_jobs == self.max_scheduled_jobs)
        {
            return None;
        }
        let profile = crate::profiling::Profile::new(
            URL_SAFE_NO_PAD.encode(id),
            Some(Arc::clone(&self.downloaded_bytes)),
        );
        state.ids.insert(id, Arc::clone(&profile));
        state.bytes += bytes;
        if scheduled {
            state.scheduled_bytes += bytes;
            state.scheduled_jobs += 1;
        }
        Some(Reservation {
            admission: Arc::clone(self),
            id,
            bytes,
            scheduled,
            profile,
        })
    }

    fn reserve_scheduled(self: &Arc<Self>, id: [u8; 32], data_size: usize) -> Option<Reservation> {
        let bytes = data_size.checked_add(MAX_JSON_BYTES)?;
        self.reserve_inner(id, bytes, true)
    }

    fn track_scan(&self, id: [u8; 32], sequence: u64, after: Option<Arc<BundleScan>>) {
        let mut state = self.state.lock();
        if state.ids.contains_key(&id) {
            state
                .scan_cursors
                .entry(id)
                .and_modify(|saved| {
                    if sequence < saved.0 {
                        *saved = (sequence, after.clone());
                    }
                })
                .or_insert((sequence, after));
        }
    }

    fn scan_checkpoint(&self, boundary: Option<&BundleScan>) -> Option<BundleScan> {
        // Replay the page containing the earliest outstanding root after a restart.
        let mut checkpoint = self
            .state
            .lock()
            .scan_cursors
            .values()
            .min_by_key(|(sequence, _)| sequence)
            .map(|(_, cursor)| cursor.as_deref())
            .unwrap_or(boundary)
            .cloned();
        if let (Some(checkpoint), Some(boundary)) = (checkpoint.as_mut(), boundary)
            && boundary.live < checkpoint.live
        {
            checkpoint.live.clone_from(&boundary.live);
        }
        checkpoint
    }

    fn indexed(&self, count: u64) {
        if count > 0 {
            if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) {
                self.last_indexed_at.store(now.as_secs(), Ordering::Relaxed);
            }
        }
    }

    fn failed(&self, message: &'static str, root: Option<(&str, u64)>, error: &anyhow::Error) {
        let mut failure = serde_json::json!({
            "message": message,
            "reason": crate::diagnostics::error_text(error, true),
            "at": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        });
        if let Some((id, height)) = root {
            failure["root"] = id.into();
            failure["height"] = height.into();
        }
        self.status.lock().last_failure = Some(failure);
    }
}

struct Reservation {
    admission: Arc<Admission>,
    id: [u8; 32],
    bytes: usize,
    scheduled: bool,
    profile: Arc<crate::profiling::Profile>,
}

impl Reservation {
    fn shrink(&mut self, bytes: usize) -> Result<()> {
        ensure!(
            bytes <= self.bytes,
            "bundle exceeds retained-byte reservation"
        );
        let mut state = self.admission.state.lock();
        state.bytes -= self.bytes - bytes;
        if self.scheduled {
            state.scheduled_bytes -= self.bytes - bytes;
        }
        self.bytes = bytes;
        self.admission.changed.notify_one();
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.profile.finish("cancelled");
        let mut state = self.admission.state.lock();
        state.ids.remove(&self.id);
        state.scan_cursors.remove(&self.id);
        state.bytes -= self.bytes;
        if self.scheduled {
            state.scheduled_bytes -= self.bytes;
            state.scheduled_jobs -= 1;
        }
        self.admission.changed.notify_one();
    }
}

enum JobContent {
    Complete(Arc<VerifiedRoot>),
    Streamed { height: u64 },
    Partial(Arc<crate::AuthenticatedRoot>),
}

impl JobContent {
    fn height(&self) -> u64 {
        match self {
            Self::Complete(root) => root.data.block_height,
            Self::Streamed { height } => *height,
            Self::Partial(root) => root.block_height,
        }
    }
}

struct Job {
    // Content and metadata are dropped before their admission is released.
    root: JobContent,
    reservation: Reservation,
}

#[derive(Clone)]
pub(crate) struct BundleSubmitter {
    sender: mpsc::Sender<Job>,
    admission: Arc<Admission>,
}

impl BundleSubmitter {
    pub(crate) fn submit(&self, root: &Arc<VerifiedRoot>) {
        let mut id = [0; 32];
        if !matches!(URL_SAFE_NO_PAD.decode_slice(&root.data.id, &mut id), Ok(32))
            || root
                .metadata_bytes()
                .saturating_add(std::mem::size_of::<Job>())
                > MAX_JSON_BYTES
            || require_bundle_tags(&root.tags).is_err()
        {
            return;
        }
        let Some(reservation) = self.admission.reserve(id, job_bytes(root)) else {
            return;
        };
        reservation.profile.set_size(root.data.bytes.len() as u128);
        let Ok(permit) = self.sender.try_reserve() else {
            return;
        };
        permit.send(Job {
            root: JobContent::Complete(Arc::clone(root)),
            reservation,
        });
    }

    pub(crate) fn submit_partial(&self, root: &Arc<crate::AuthenticatedRoot>) {
        let Ok(id) = crate::decode_fixed::<32>(&root.id, "bundle root ID") else {
            return;
        };
        let metadata = root
            .metadata_bytes()
            .saturating_add(std::mem::size_of::<Job>());
        if metadata > MAX_JSON_BYTES || require_bundle_tags(&root.tags).is_err() {
            return;
        }
        let Some(reservation) = self.admission.reserve(
            id,
            metadata.saturating_add(root.bytes.len().max(root.bytes.resident_len())),
        ) else {
            return;
        };
        reservation.profile.set_size(root.bytes.len() as u128);
        let Ok(permit) = self.sender.try_reserve() else {
            return;
        };
        permit.send(Job {
            root: JobContent::Partial(Arc::clone(root)),
            reservation,
        });
    }

    pub(crate) fn last_indexed_at(&self) -> u64 {
        self.admission.last_indexed_at.load(Ordering::Relaxed)
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    pub(crate) fn status(&self) -> serde_json::Value {
        let status = self.admission.status.lock();
        let profiles: Vec<_> = self.admission.state.lock().ids.values().cloned().collect();
        let mut jobs: Vec<_> = profiles
            .iter()
            .map(|profile| profile.live_snapshot())
            .filter(|job| job.outcome == "running")
            .collect();
        jobs.sort_unstable_by(|a, b| {
            (a.phase == "queued")
                .cmp(&(b.phase == "queued"))
                .then_with(|| b.elapsed_seconds.total_cmp(&a.elapsed_seconds))
        });
        let queued = jobs.iter().filter(|job| job.phase == "queued").count();
        let rate = status
            .download_sample
            .filter(|(at, _)| at.elapsed() <= Duration::from_secs(15))
            .and(status.download_rate);
        serde_json::json!({
            "running": !self.is_closed(),
            "chain": status.chain,
            "bundles": if status.bundles == "disabled" {
                "disabled"
            } else if self.admission.paused.load(Ordering::Relaxed) {
                "waiting for chain"
            } else if status.bundles == "idle" && !profiles.is_empty() {
                "fetching or queued"
            } else { status.bundles },
            "last_failure": status.last_failure,
            "live": {
                "scan_height": status.live_scan_height,
                "active": jobs.len() - queued,
                "queued": queued,
                "downloading": jobs.iter().filter(|job| job.downloading).count(),
                "verifying": jobs.iter().filter(|job| job.verifying).count(),
                "persisting": jobs.iter().filter(|job| job.persisting).count(),
                "downloaded_bytes": self.admission.downloaded_bytes.load(Ordering::Relaxed),
                "download_bytes_per_second": rate,
                "jobs": jobs,
            },
        })
    }
}

fn job_bytes(root: &VerifiedRoot) -> usize {
    root.retained_bytes()
        .saturating_add(std::mem::size_of::<Job>())
}

pub struct BundleWorker {
    cancel: Option<oneshot::Sender<()>>,
    finished: Option<oneshot::Receiver<()>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
    admission: Arc<Admission>,
}

impl BundleWorker {
    fn cancel(&mut self) {
        self.admission.state.lock().closed = true;
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
    }

    pub async fn shutdown(mut self) -> Result<()> {
        self.cancel();
        if let Some(finished) = self.finished.take() {
            let _ = finished.await;
        }
        let thread = self.thread.take().expect("bundle worker thread");
        tokio::task::spawn_blocking(move || {
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("bundle worker thread panicked"))?
        })
        .await
        .context("joining bundle worker")?
    }
}

impl Drop for BundleWorker {
    fn drop(&mut self) {
        self.cancel();
        // Do not block an HTTP runtime in Drop. The cancelled thread owns and drops
        // its runtime, receiver and DB drivers; no submitter is retained by that thread.
    }
}

pub(crate) async fn start(
    config: Config,
    disk_cache: Option<DiskCache>,
    database_url: String,
    direct_cache: Arc<std::sync::Mutex<ContentCache>>,
    peers: Arc<crate::peers::PeerState>,
    index_bundles: bool,
) -> Result<(BundleSubmitter, BundleWorker)> {
    let admission = Admission::new(
        config.index_max_bytes,
        config.index_downloads + MAX_JOBS,
        true,
    );
    admission.status.lock().chain = if config.index_chain {
        "starting"
    } else {
        "disabled"
    };
    if !index_bundles {
        admission.status.lock().bundles = "disabled";
    }
    admission
        .paused
        .store(config.index_chain || !index_bundles, Ordering::Relaxed);
    let (sender, receiver) = mpsc::channel(MAX_JOBS);
    let (cancel, mut cancelled) = oneshot::channel();
    let (ready, readiness) = oneshot::channel();
    let (finished, completion) = oneshot::channel();
    let worker_admission = Arc::clone(&admission);
    let thread = thread::Builder::new()
        .name("bundle-indexer".to_owned())
        .spawn(move || {
            let result = (|| -> Result<()> {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .thread_name("bundle-worker")
                    .enable_all()
                    .max_blocking_threads(BLOCKING_THREADS)
                    .build()
                    .context("creating bundle worker runtime")?;
                let result = runtime.block_on(crate::BACKGROUND_CPU.scope((), async move {
                    let startup_timeout = config.request_timeout.saturating_mul(3);
                    let initialize = async {
                        let mut gateway = Gateway::new(config)?.with_database(&database_url).await?;
                        gateway.disk_cache = disk_cache;
                        gateway.direct_cache = direct_cache;
                        gateway.peers = peers;
                        let store = BlockStore::connect(&database_url).await?;
                        // Fail startup if the bundle schema is absent. Never migrate here.
                        store.require_bundle_schema().await?;
                        let chain_store = if gateway.config.index_chain && index_bundles {
                            Some(BlockStore::connect(&database_url).await?)
                        } else {
                            None
                        };
                        let (store, chain_store) = if index_bundles {
                            (Some(store), chain_store)
                        } else {
                            (None, Some(store))
                        };
                        Ok::<_, anyhow::Error>((Arc::new(gateway), store, chain_store))
                    };
                    let (gateway, store, mut chain_store) = tokio::select! {
                        biased;
                        _ = &mut cancelled => return Ok(()),
                        result = timeout(startup_timeout, initialize) => {
                            result.context("initializing bundle worker timed out")??
                        }
                    };
                    if ready.send(()).is_err() {
                        return Ok(());
                    }
                    let follow_chain = async {
                        let Some(store) = chain_store.as_mut() else {
                            return std::future::pending::<Result<()>>().await;
                        };
                        loop {
                            worker_admission.status.lock().chain = "indexing";
                            let result = crate::indexer::follow_chain_step(&gateway, store, |caught_up| {
                                let was_paused = worker_admission.paused.swap(!caught_up || !index_bundles, Ordering::Relaxed);
                                if index_bundles && was_paused && caught_up {
                                    worker_admission.live_pending.store(true, Ordering::Relaxed);
                                    worker_admission.changed.notify_one();
                                }
                            }).await;
                            match result {
                                Ok(true) => {
                                    if index_bundles {
                                        worker_admission.live_pending.store(true, Ordering::Relaxed);
                                        worker_admission.changed.notify_one();
                                    }
                                    tokio::task::yield_now().await;
                                }
                                result => {
                                    worker_admission.status.lock().chain = if result.is_err() { "retrying" } else { "waiting" };
                                    if let Err(error) = result {
                                        worker_admission.paused.store(true, Ordering::Relaxed);
                                        eprintln!("following chain failed: {error:#}");
                                        worker_admission.failed("Couldn't follow the chain", None, &error);
                                    }
                                    tokio::time::sleep(RETRY_INTERVAL).await;
                                }
                            }
                        }
                    };
                    tokio::select! {
                        biased;
                        _ = &mut cancelled => Ok(()),
                        result = async {
                            run(Arc::clone(&gateway), store.unwrap(), Some(receiver), Arc::clone(&worker_admission), None).await.map(|_| ())
                        }, if index_bundles => result,
                        result = follow_chain => result,
                    }
                }));
                // Runtime shutdown (including blocking I/O) is on its owning OS thread.
                drop(runtime);
                result
            })();
            match &result {
                Ok(()) => eprintln!("bundle worker stopped"),
                Err(error) => eprintln!("bundle worker stopped: {error:#}"),
            }
            let _ = finished.send(());
            result
        })
        .context("starting bundle worker thread")?;
    let worker = BundleWorker {
        cancel: Some(cancel),
        finished: Some(completion),
        thread: Some(thread),
        admission: Arc::clone(&admission),
    };
    if readiness.await.is_err() {
        worker.shutdown().await?;
        bail!("bundle worker stopped before becoming ready");
    }
    Ok((BundleSubmitter { sender, admission }, worker))
}

pub(crate) async fn import(
    gateway: Gateway,
    store: BlockStore,
    start: u64,
    end: u64,
) -> Result<(u64, u64)> {
    let admission = Admission::new(
        gateway.config.index_max_bytes,
        gateway.config.index_downloads,
        false,
    );
    crate::BACKGROUND_CPU
        .scope(
            (),
            run(
                Arc::new(gateway),
                store,
                None,
                admission,
                Some((start, end)),
            ),
        )
        .await
}

async fn run(
    gateway: Arc<Gateway>,
    store: BlockStore,
    mut requests: Option<mpsc::Receiver<Job>>,
    admission: Arc<Admission>,
    range: Option<(u64, u64)>,
) -> Result<(u64, u64)> {
    let (sender, mut ready) = mpsc::channel(gateway.config.index_downloads);
    // The caller's connection serves the short completion checks, so a long discovery
    // scan never delays them. Every worker connection can be checked out at once, so it
    // also reads the tag cache counters they all share.
    let check_store = store;
    let pre_intern = crate::indexer::pre_intern_tags_enabled();
    // Pre-interning adds dictionary lookups beside the commits, bounded like the writers.
    let pre_intern_permits = Arc::new(tokio::sync::Semaphore::new(
        gateway.config.index_writers.max(1),
    ));
    let mut stores = Vec::with_capacity(INDEX_WORKERS);
    for _ in 0..INDEX_WORKERS {
        // Each worker pairs its commit connection with one that resolves the next
        // batch's tags.
        let intern_store = if pre_intern {
            Some(check_store.reconnect().await?)
        } else {
            None
        };
        stores.push((check_store.reconnect().await?, intern_store));
    }
    let produce = download_pending(&gateway, &check_store, sender, &admission, range);
    let consume = async {
        let mut roots = 0;
        let mut occurrences = 0;
        let mut indexing = tokio::task::JoinSet::new();
        let mut downloads_finished = false;
        let mut snapshots = tokio::time::interval(Duration::from_secs(5));
        snapshots.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tag_cache_samples = tokio::time::interval(TAG_CACHE_LOG_INTERVAL);
        tag_cache_samples.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tag_cache_logged = TagCacheStats::default();
        loop {
            if downloads_finished && requests.is_none() && indexing.is_empty() {
                break;
            }
            let job = tokio::select! {
                _ = tokio::time::sleep(POLL_INTERVAL), if admission.paused.load(Ordering::Relaxed) => {
                    continue;
                }
                _ = snapshots.tick() => {
                    let now = Instant::now();
                    let bytes = admission.downloaded_bytes.load(Ordering::Relaxed);
                    {
                        let mut status = admission.status.lock();
                        status.download_rate = status.download_sample.and_then(|(at, previous)| {
                            let elapsed = now.duration_since(at);
                            (elapsed >= Duration::from_secs(1) && elapsed <= Duration::from_secs(15))
                                .then(|| bytes.saturating_sub(previous) as f64 / elapsed.as_secs_f64())
                        });
                        status.download_sample = Some((now, bytes));
                    }
                    let profiles: Vec<_> = admission.state.lock().ids.values().cloned().collect();
                    for profile in profiles {
                        eprintln!("bundle_profile {}", profile.snapshot("sample"));
                    }
                    continue;
                }
                _ = tag_cache_samples.tick() => {
                    let stats = check_store.tag_cache_stats();
                    if let Some(summary) = tag_cache_summary(&stats, &tag_cache_logged) {
                        eprintln!("{summary}");
                        tag_cache_logged = stats;
                    }
                    continue;
                }
                Some(result) = indexing.join_next(), if !indexing.is_empty() => {
                    let (worker, id, height, result): (
                        (BlockStore, Option<BlockStore>),
                        String,
                        u64,
                        Result<u64>,
                    ) = result.context("bundle indexing task failed")?;
                    stores.push(worker);
                    admission.status.lock().bundles = if indexing.is_empty() { "idle" } else { "indexing" };
                    match result {
                        Ok(count) => {
                            roots += 1;
                            occurrences += count;
                        }
                        Err(error) if range.is_some() => return Err(error),
                        Err(error) => {
                            admission.failed("Couldn't index bundle", Some((id.as_str(), height)), &error);
                            eprintln!("indexing bundle {id} failed: {error:#}");
                        }
                    }
                    continue;
                }
                job = async { requests.as_mut().unwrap().recv().await }, if requests.is_some() && !stores.is_empty()
                    && !admission.paused.load(Ordering::Relaxed) => {
                    match job {
                        Some(job) => job,
                        None => { requests = None; continue; }
                    }
                }
                job = ready.recv(), if !downloads_finished && !stores.is_empty()
                    && !admission.paused.load(Ordering::Relaxed) => {
                    match job {
                        Some(job) => job,
                        None => { downloads_finished = true; continue; }
                    }
                }
            };
            let id = URL_SAFE_NO_PAD.encode(job.reservation.id);
            let height = job.root.height();
            admission.status.lock().bundles = "indexing";
            let (mut store, mut intern_store) = stores.pop().expect("available bundle writer");
            let gateway = Arc::clone(&gateway);
            let pre_intern_permits = Arc::clone(&pre_intern_permits);
            indexing.spawn(crate::BACKGROUND_CPU.scope((), async move {
                let pre_intern = intern_store.as_mut().map(|store| TagPreInterner {
                    store,
                    permits: &pre_intern_permits,
                });
                let result = process_job(&gateway, &mut store, pre_intern, job).await;
                if result.is_err() {
                    refresh_connections(&mut store, &mut intern_store).await;
                }
                ((store, intern_store), id, height, result)
            }));
        }
        // A bounded import can finish between samples.
        let stats = check_store.tag_cache_stats();
        if let Some(summary) = tag_cache_summary(&stats, &tag_cache_logged) {
            eprintln!("{summary}");
        }
        Ok((roots, occurrences))
    };
    let (_, summary) = tokio::try_join!(produce, consume)?;
    Ok(summary)
}

/// A failed bundle can leave a statement running on either connection, or a connection
/// that is gone. The next root gets fresh ones instead of queueing behind that.
async fn refresh_connections(store: &mut BlockStore, intern_store: &mut Option<BlockStore>) {
    for connection in std::iter::once(store).chain(intern_store) {
        match connection.reconnect().await {
            Ok(fresh) => *connection = fresh,
            // Dropping the abandoned transaction already queued its rollback, so the old
            // connection stays usable. The next failure tries again.
            Err(error) => eprintln!("reconnecting a bundle worker connection failed: {error:#}"),
        }
    }
}

/// One line per interval in which the tag dictionary cache was used.
fn tag_cache_summary(stats: &TagCacheStats, logged: &TagCacheStats) -> Option<String> {
    let hits = stats.hits.saturating_sub(logged.hits);
    let lookups = hits + stats.misses.saturating_sub(logged.misses);
    (lookups > 0).then(|| {
        format!(
            "tag_cache hits={} misses={} interval_hit_rate={:.1}% entries={} bytes={} evictions={} invalidations={}",
            stats.hits,
            stats.misses,
            100.0 * hits as f64 / lookups as f64,
            stats.entries,
            stats.bytes,
            stats.evictions,
            stats.invalidations
        )
    })
}

async fn download_pending(
    gateway: &Gateway,
    check_store: &BlockStore,
    sender: mpsc::Sender<Job>,
    admission: &Arc<Admission>,
    range: Option<(u64, u64)>,
) -> Result<()> {
    let checkpoint_store = gateway
        .block_store
        .as_ref()
        .context("bundle downloads require a database")?;
    let discovery_store = checkpoint_store.bundle_discovery_reader().await?;
    let store = &discovery_store;
    let discovery_range = range.or_else(|| {
        (gateway.config.index_bundle_start_height > 0)
            .then_some((gateway.config.index_bundle_start_height, i64::MAX as u64))
    });
    let mut downloads = FuturesUnordered::new();
    let mut cursor = if range.is_none() {
        loop {
            match timeout(
                gateway.config.request_timeout,
                checkpoint_store.bundle_scan_cursor(),
            )
            .await
            .context("loading bundle scan cursor timed out")
            .and_then(|result| result)
            {
                Ok(cursor) => break cursor,
                Err(error) => checkpoint_read_failed(admission, &error).await,
            }
        }
    } else {
        None
    };
    let mut page_start = cursor.clone().map(Arc::new);
    let mut sequence = 0;
    let mut range_cursor = None;
    let mut was_paused = true;
    let mut saved_cursor = cursor.clone();
    let mut checkpoint_at = Instant::now();
    let mut pending: Option<(Vec<u8>, u64, u128)> = None;
    let mut candidates = Vec::<(Vec<u8>, u64, u128)>::new().into_iter();
    let mut discovery = None;
    let mut discovery_poll_at = Instant::now();
    let mut rewind_live = false;
    let mut exhausted = false;
    let mut next_poll = Instant::now();
    loop {
        let paused = admission.paused.load(Ordering::Relaxed);
        if !paused && (admission.live_pending.swap(false, Ordering::Relaxed) || was_paused) {
            // Pick up live work at the next page boundary instead of discarding admitted
            // candidates or a running discovery query.
            rewind_live = true;
            next_poll = Instant::now();
            if Instant::now() < discovery_poll_at {
                // Still sleeping before its query, so nothing is lost.
                discovery = None;
            }
        }
        was_paused = paused;
        if !paused && range.is_none() && cursor.is_none() {
            let state = match timeout(gateway.config.request_timeout, checkpoint_store.state())
                .await
                .context("loading bundle scan boundary timed out")
                .and_then(|result| result)
            {
                Ok(state) => state,
                Err(error) => {
                    checkpoint_read_failed(admission, &error).await;
                    continue;
                }
            };
            let Some(height) = state.and_then(|state| {
                state
                    .imported_through
                    .map(|height| height.min(state.checkpoint.height))
            }) else {
                tokio::time::sleep(POLL_INTERVAL).await;
                continue;
            };
            cursor = Some(BundleScan {
                boundary: i64::try_from(height)?,
                live: None,
                backfill: None,
            });
        }
        if paused && downloads.is_empty() && discovery.is_none() {
            tokio::time::sleep(POLL_INTERVAL).await;
            continue;
        }
        if range.is_none() && Instant::now() >= checkpoint_at {
            checkpoint_at = Instant::now() + POLL_INTERVAL;
            let boundary = if pending.is_some() || candidates.len() > 0 {
                page_start.as_deref()
            } else {
                cursor.as_ref()
            };
            let checkpoint = admission.scan_checkpoint(boundary);
            if checkpoint != saved_cursor {
                match timeout(
                    gateway.config.request_timeout,
                    checkpoint_store.save_bundle_scan_cursor(checkpoint.as_ref()),
                )
                .await
                .context("saving bundle scan cursor timed out")
                .and_then(|result| result)
                {
                    Ok(()) => saved_cursor = checkpoint,
                    Err(error) => {
                        eprintln!("saving bundle scan cursor failed: {error:#}");
                        admission.failed("Couldn't save the bundle scan position", None, &error);
                        checkpoint_at = Instant::now() + RETRY_INTERVAL;
                    }
                }
            }
        }
        if pending.is_none() && downloads.len() < gateway.config.index_downloads {
            pending = candidates.next();
        }
        if !paused && let Some((root_id, height, data_size)) = pending.take() {
            let id: [u8; 32] = root_id
                .as_slice()
                .try_into()
                .context("invalid pending bundle ID")?;
            let size = usize::try_from(data_size).context("bundle exceeds addressable range")?;
            let streamed = size > gateway.config.max_data_size
                || (size > gateway.config.max_memory_data_size
                    && size > gateway.config.max_spool_bytes)
                || size
                    .checked_add(MAX_JSON_BYTES)
                    .is_none_or(|bytes| bytes > admission.max_scheduled_bytes);
            // Streaming charges the bounded parser/hash working set, independent of payload length.
            let charge = if streamed { 16 * MAX_JSON_BYTES } else { size };
            ensure!(
                charge
                    .checked_add(MAX_JSON_BYTES)
                    .is_some_and(|bytes| bytes <= admission.max_scheduled_bytes),
                "indexing byte budget cannot hold the streaming working set"
            );
            if !admission.state.lock().ids.contains_key(&id) {
                let spool = if streamed || size <= gateway.config.max_memory_data_size {
                    Ok(None)
                } else {
                    gateway.spool_budget.reserve(size).map(Some)
                };
                let reserved = spool.ok().and_then(|spool| {
                    admission
                        .reserve_scheduled(id, charge)
                        .map(|reservation| (reservation, spool))
                });
                if let Some((mut reservation, spool)) = reserved {
                    reservation.profile.set_size(data_size);
                    downloads.push(async move {
                        let encoded = URL_SAFE_NO_PAD.encode(id);
                        if streamed {
                            return (
                                encoded,
                                height,
                                Ok(Some(Job {
                                    root: JobContent::Streamed { height },
                                    reservation,
                                })),
                            );
                        }
                        let profile = Arc::clone(&reservation.profile);
                        profile.phase(1);
                        let result = crate::profiling::scope(
                            Some(Arc::clone(&profile)),
                            crate::content::DOWNLOAD_SPOOL.scope(
                                std::cell::RefCell::new(spool),
                                async {
                                    let root = fetch_scheduled(
                                        gateway,
                                        check_store,
                                        &id,
                                        &encoded,
                                        height,
                                    )
                                    .await?;
                                    if let Some(root) = &root {
                                        ensure!(
                                            root.data.bytes.len() == size,
                                            "bundle size changed after admission"
                                        );
                                        reservation.shrink(job_bytes(root))?;
                                    }
                                    Ok::<_, anyhow::Error>(root)
                                },
                            ),
                        )
                        .await;
                        let result = match result {
                            Ok(Some(root)) => {
                                profile.phase(0);
                                Ok(Some(Job {
                                    root: JobContent::Complete(root),
                                    reservation,
                                }))
                            }
                            Ok(None) => {
                                profile.finish("skipped");
                                Ok(None)
                            }
                            Err(error) => {
                                profile.finish("failed");
                                Err(error)
                            }
                        };
                        (encoded, height, result)
                    });
                } else {
                    pending = Some((root_id, height, data_size));
                }
            }
            if range.is_none() {
                admission.track_scan(id, sequence, page_start.clone());
            }
        }
        if exhausted && downloads.is_empty() && range.is_some() {
            return Ok(());
        }
        if !paused
            && discovery.is_none()
            && pending.is_none()
            && candidates.len() == 0
            && downloads.len() < gateway.config.index_downloads
            && (!exhausted || range.is_none())
        {
            if rewind_live {
                if let Some(scan) = cursor.as_mut() {
                    match timeout(gateway.config.request_timeout, checkpoint_store.state())
                        .await
                        .context("loading live scan checkpoint timed out")
                        .and_then(|result| result)
                    {
                        Ok(state) => {
                            if let Some(state) = state {
                                // Revisit the unstable window after metadata changes or a restart.
                                scan.rewind_live(i64::try_from(state.checkpoint.height)?);
                            }
                            rewind_live = false;
                        }
                        // Downloads may be in flight, so scan on and rewind before the next page.
                        Err(error) => {
                            eprintln!("reading bundle scan progress failed: {error:#}");
                            admission.failed(
                                "Couldn't read the bundle scan position",
                                None,
                                &error,
                            );
                        }
                    }
                } else {
                    rewind_live = false;
                }
            }
            discovery_poll_at = next_poll;
            let after = cursor.clone();
            let bounded_after = range_cursor.clone();
            let poll_at = next_poll;
            // Keep this query alive across download completions and admission wakeups.
            discovery = Some(Box::pin(async move {
                sleep_until(poll_at).await;
                timeout(Duration::from_secs(125), async {
                    if range.is_some() {
                        store
                            .pending_bundles_after(bounded_after.as_ref(), discovery_range, false)
                            .await
                            .map(|page| (page, false))
                    } else {
                        store
                            .pending_bundle_scan(
                                after.as_ref().expect("initialized bundle scan"),
                                gateway.config.index_bundle_start_height,
                            )
                            .await
                    }
                })
                .await
                .context("discovering pending bundles timed out")?
            }));
        }
        tokio::select! {
            result = downloads.next(), if !downloads.is_empty() => {
                let (id, height, result) = result.expect("nonempty downloads");
                match result {
                    Ok(Some(job)) => sender.send(job).await.map_err(|_| anyhow::anyhow!("bundle writer stopped"))?,
                    Ok(None) => {}
                    Err(error) if range.is_some() => return Err(error),
                    Err(error) => {
                        admission.failed("Couldn't download bundle", Some((id.as_str(), height)), &error);
                        eprintln!("retrieving scheduled bundle {id} failed: {error:#}");
                    }
                }
            }
            _ = admission.changed.notified() => {}
            _ = gateway.spool_budget.released.notified(), if pending.is_some() => {}
            result = async { discovery.as_mut().expect("pending discovery").await }, if discovery.is_some() => {
                discovery = None;
                if let Ok((page, _)) = &result
                    && let Some(height) = page.live_scanned_height
                {
                    admission.status.lock().live_scan_height = Some(height);
                }
                match result {
                    Ok((page, backfill)) if page.after.is_some() => {
                        sequence += 1;
                        page_start = cursor.clone().map(Arc::new);
                        if let Some(cursor) = cursor.as_mut() {
                            if backfill {
                                cursor.backfill = page.after;
                            } else {
                                cursor.live = page.after;
                            }
                        } else {
                            range_cursor = page.after;
                        }
                        candidates = page.roots.into_iter();
                        exhausted = false;
                        next_poll = Instant::now();
                    }
                    Ok(_) => {
                        exhausted = true;
                        if let Some(cursor) = cursor.as_mut() {
                            cursor.live = None;
                            cursor.backfill = None;
                        }
                        range_cursor = None;
                        next_poll = Instant::now() + RETRY_INTERVAL;
                    }
                    Err(error) if range.is_some() => return Err(error),
                    Err(error) => {
                        eprintln!("discovering pending bundles failed: {error:#}");
                        admission.failed("Couldn't find pending bundles", None, &error);
                        next_poll = Instant::now() + RETRY_INTERVAL;
                    }
                }
            }
            _ = std::future::ready(()), if !paused && pending.is_none()
                && candidates.len() > 0 && downloads.len() < gateway.config.index_downloads => {}
            _ = tokio::time::sleep(POLL_INTERVAL), if pending.is_some() => {}
        }
    }
}

// A stalled database delays the scan instead of stopping the worker.
async fn checkpoint_read_failed(admission: &Admission, error: &anyhow::Error) {
    eprintln!("reading bundle scan progress failed: {error:#}");
    admission.failed("Couldn't read the bundle scan position", None, error);
    tokio::time::sleep(RETRY_INTERVAL).await;
}

async fn fetch_scheduled(
    gateway: &Gateway,
    store: &BlockStore,
    id: &[u8; 32],
    encoded: &str,
    height: u64,
) -> Result<Option<Arc<VerifiedRoot>>> {
    crate::retrieval_deadline(gateway.config.retrieval_timeout, async {
        if timeout(gateway.config.request_timeout, store.bundle_complete(id))
            .await
            .context("checking bundle completion timed out")??
        {
            return Ok(None);
        }
        let root = gateway.retrieve_direct_with_tags(encoded).await?;
        ensure!(
            root.data.block_height == height,
            "bundle root canonical height changed"
        );
        Ok(Some(root))
    })
    .await
    .context("retrieving scheduled bundle timed out")?
}

async fn process_job(
    gateway: &Gateway,
    store: &mut BlockStore,
    pre_intern: Option<TagPreInterner<'_>>,
    job: Job,
) -> Result<u64> {
    let Job { root, reservation } = job;
    let profile = Arc::clone(&reservation.profile);
    profile.phase(1);
    let result = crate::profiling::scope(Some(Arc::clone(&profile)), async {
        let root = match root {
            JobContent::Streamed { height } => {
                let count = crate::indexer::index_streamed_bundle(
                    gateway,
                    store,
                    pre_intern,
                    &reservation.id,
                    height,
                )
                .await?;
                reservation.admission.indexed(count);
                return Ok(count);
            }
            JobContent::Partial(root) => {
                let count =
                    crate::indexer::index_authenticated_bundle(gateway, store, pre_intern, &root)
                        .await?;
                reservation.admission.indexed(count);
                return Ok(count);
            }
            JobContent::Complete(root) => root,
        };
        crate::retrieval_deadline(gateway.config.retrieval_timeout, async {
            if timeout(
                gateway.config.request_timeout,
                store.bundle_complete(&reservation.id),
            )
            .await
            .context("checking bundle completion timed out")??
            {
                return Ok(0);
            }
            let count = index_bundle_content(gateway, store, pre_intern, root).await?;
            reservation.admission.indexed(count);
            Ok(count)
        })
        .await
        .context("indexing bundle timed out")?
    })
    .await;
    profile.finish(if result.is_ok() {
        "completed"
    } else {
        "failed"
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::{ContentWriter, SpoolBudget};
    use crate::{Tag, VerifiedData, content::Content};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires ar_io_rust_test; run serially; temporarily changes the trusted source"]
    async fn chain_catch_up_keeps_disabled_bundles_paused() -> Result<()> {
        let url = std::env::var("DATABASE_URL")?;
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await?;
        let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        let database: String = client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let original = client.query_one(
            "SELECT source,start_height,imported_through FROM public.block_index_state WHERE singleton", &[]
        ).await?;
        let source: String = original.get(0);
        let start_height: i64 = original.get(1);
        let through = u64::try_from(
            original
                .get::<_, Option<i64>>(2)
                .context("requires an imported chain fixture")?,
        )?;
        let store = BlockStore::connect(&url).await?;
        ensure!(
            store
                .pending_metadata_blocks(0, through, 1)
                .await?
                .first()
                .is_none_or(|block| block.height > 0)
                && store
                    .pending_transactions(0, through, 1, &[])
                    .await?
                    .first()
                    .is_none_or(|(_, height)| *height > 0),
            "fixture must allow chain catch-up at safe height zero"
        );
        drop(store);
        let info_requests = Arc::new(AtomicU64::new(0));
        let requests = Arc::clone(&info_requests);
        let node = axum::Router::new()
            .route(
                "/info",
                axum::routing::get(move || {
                    requests.fetch_add(1, Ordering::Relaxed);
                    async { axum::Json(serde_json::json!({"height": crate::CONSENSUS_DEPTH})) }
                }),
            )
            .fallback(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE });
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let mock_source = format!("http://{}", listener.local_addr()?);
        let _node = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, node).await.unwrap();
        }));
        client
            .execute(
                "UPDATE public.block_index_state SET source=$1,start_height=0 WHERE singleton",
                &[&mock_source],
            )
            .await?;
        let result = async {
            let mut config = Config::new(
                &mock_source,
                &mock_source,
                vec![mock_source.clone()],
                Duration::from_secs(5),
                1,
                1024,
            )?;
            config.index_chain = true;
            let gateway = Gateway::new(config)?.with_database(&url).await?;
            let (gateway, worker) = gateway.with_bundle_indexing(&url, false).await?;
            let submitter = gateway
                .bundle_indexer
                .as_ref()
                .context("missing indexing status")?;
            let observed = timeout(Duration::from_secs(5), async {
                while submitter.status()["chain"] != "retrying" {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                ensure!(
                    info_requests.load(Ordering::Relaxed) >= 2,
                    "chain follower did not reach catch-up"
                );
                ensure!(
                    worker.admission.paused.load(Ordering::Relaxed),
                    "chain catch-up enabled bundles"
                );
                ensure!(
                    !worker.admission.live_pending.load(Ordering::Relaxed),
                    "disabled bundle scan was scheduled"
                );
                submitter.submit(&root(241, vec![0; 64].into()));
                ensure!(
                    worker.admission.state.lock().ids.is_empty(),
                    "disabled worker accepted a bundle"
                );
                ensure!(
                    submitter.status()["bundles"] == "disabled",
                    "disabled bundle status was lost"
                );
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("chain follower did not run");
            worker.shutdown().await?;
            observed?
        }
        .await;
        if result.is_ok() {
            client.execute(
                "UPDATE public.block_index_state SET source=$1,start_height=$2 WHERE singleton AND source=$3",
                &[&source,&start_height,&mock_source]
            ).await?;
        } else {
            eprintln!(
                "Preserved failed fixture. Original source={source:?}, start_height={start_height}"
            );
        }
        result
    }

    #[test]
    fn live_status_tracks_active_jobs_and_retains_downloads_after_completion() {
        let admission = Admission::new(64 * MAX_JSON_BYTES, 8, false);
        let (sender, _receiver) = mpsc::channel(8);
        let submitter = BundleSubmitter {
            sender,
            admission: Arc::clone(&admission),
        };
        let queued = admission.reserve_scheduled([1; 32], 0).unwrap();
        queued.profile.set_size(2 * 1024 * 1024 * 1024);
        let active = admission.reserve_scheduled([2; 32], 0).unwrap();
        active.profile.set_size(4096);
        active.profile.phase(2);
        let timer = crate::profiling::start_for(
            &Some(Arc::clone(&active.profile)),
            crate::profiling::Stage::ChunkBody,
        )
        .unwrap();
        timer.add_bytes(1024);
        let status = submitter.status();
        assert_eq!(status["live"]["active"], 1);
        assert_eq!(status["live"]["queued"], 1);
        assert_eq!(status["live"]["downloading"], 1);
        assert_eq!(status["live"]["jobs"][0]["activity"], "downloading");
        assert_eq!(
            status["live"]["jobs"][1]["data_size"],
            2_u64 * 1024 * 1024 * 1024
        );
        timer.finish(false, 0);
        drop(active);
        assert_eq!(submitter.status()["live"]["downloaded_bytes"], 1024);
        assert_eq!(submitter.status()["live"]["active"], 0);
        drop(queued);
        assert_eq!(submitter.status()["live"]["queued"], 0);
    }

    #[test]
    fn tag_cache_summary_reports_the_interval_and_skips_idle_ones() {
        let logged = TagCacheStats {
            hits: 100,
            misses: 100,
            ..TagCacheStats::default()
        };
        assert_eq!(tag_cache_summary(&logged, &logged), None);
        let stats = TagCacheStats {
            hits: 190,
            misses: 110,
            entries: 7,
            bytes: 4096,
            evictions: 2,
            invalidations: 1,
        };
        assert_eq!(
            tag_cache_summary(&stats, &logged).as_deref(),
            Some(
                "tag_cache hits=190 misses=110 interval_hit_rate=90.0% entries=7 bytes=4096 evictions=2 invalidations=1"
            )
        );
    }

    #[test]
    fn live_rewind_is_preserved_while_an_older_page_is_outstanding() {
        let cursor = |height| crate::database::BundleCursor {
            height,
            position: 0,
            kind: 0,
            id: vec![0; 32],
        };
        let mut scan = BundleScan {
            boundary: 100,
            live: Some(cursor(150)),
            backfill: Some(cursor(50)),
        };
        let admission = Admission::new(1024, 8, false);
        let _job = admission.reserve([1; 32], 0).unwrap();
        admission.track_scan([1; 32], 1, Some(Arc::new(scan.clone())));
        scan.rewind_live(120);
        assert_eq!(admission.scan_checkpoint(Some(&scan)), Some(scan));
    }

    #[test]
    fn scan_checkpoint_waits_for_outstanding_pages_and_preserves_wraparound() {
        let cursor = |height| {
            Arc::new(BundleScan {
                boundary: 100,
                live: None,
                backfill: Some(crate::database::BundleCursor {
                    height,
                    position: 0,
                    kind: 0,
                    id: vec![0; 32],
                }),
            })
        };
        let first_page = cursor(90);
        let second_page = cursor(80);
        let next_page = cursor(70);
        let admission = Admission::new(1024, 8, false);
        let first = admission.reserve([1; 32], 0).unwrap();
        admission.track_scan([1; 32], 1, Some(Arc::clone(&first_page)));
        let second = admission.reserve([2; 32], 0).unwrap();
        admission.track_scan([2; 32], 2, Some(Arc::clone(&second_page)));
        assert_eq!(
            admission.scan_checkpoint(Some(&next_page)),
            Some((*first_page).clone())
        );
        second.profile.finish("completed");
        drop(second);
        assert_eq!(
            admission.scan_checkpoint(Some(&next_page)),
            Some((*first_page).clone())
        );
        first.profile.finish("failed");
        drop(first);
        assert_eq!(
            admission.scan_checkpoint(Some(&next_page)),
            Some((*next_page).clone())
        );
        // An unadmitted page and a wrap both constrain progress without a reservation.
        assert_eq!(
            admission.scan_checkpoint(Some(&second_page)),
            Some((*second_page).clone())
        );
        assert_eq!(admission.scan_checkpoint(None), None);
        let wrapped = admission.reserve([3; 32], 0).unwrap();
        admission.track_scan([3; 32], 3, None);
        assert_eq!(admission.scan_checkpoint(Some(&next_page)), None);
        drop(wrapped);
        assert_eq!(
            admission.scan_checkpoint(Some(&next_page)),
            Some((*next_page).clone())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires ar_io_rust_test schema 15; temporarily changes and locks its bundle cursor"]
    async fn bundle_checkpoint_retries_after_row_lock_timeout() -> Result<()> {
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
        let mut config = Config::new(
            &source,
            "http://127.0.0.1:1",
            vec!["http://127.0.0.1:1".to_owned()],
            Duration::from_secs(10),
            1,
            1024,
        )?;
        // Keep discovery outside the test index so no content is fetched.
        config.index_bundle_start_height = i64::MAX as u64;
        let gateway = Gateway::new(config)?.with_database(&url).await?;
        let store = gateway.block_store.as_ref().unwrap();
        let original = store.bundle_scan_cursor().await?;
        let initial = BundleScan {
            boundary: 0,
            live: None,
            backfill: None,
        };
        store.save_bundle_scan_cursor(Some(&initial)).await?;
        let result = async {
            let transaction = client.transaction().await?;
            transaction.batch_execute(
                "SET LOCAL lock_timeout='1s';
                 SELECT singleton FROM public.block_index_state WHERE singleton FOR UPDATE"
            ).await?;
            let admission = Admission::new(1024, 1, false);
            let _reservation = admission.reserve([1; 32], 0).unwrap();
            admission.track_scan([1; 32], 0, None);
            let (sender, _receiver) = mpsc::channel(1);
            let mut running = Box::pin(download_pending(&gateway, store, sender, &admission, None));
            let failed = async {
                loop {
                    if admission.status.lock().last_failure.is_some() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::select! {
                result = &mut running => bail!("scheduler exited on checkpoint timeout: {result:?}"),
                result = timeout(Duration::from_secs(12), failed) => result.context("checkpoint did not time out")?,
            }
            ensure!(store.bundle_scan_cursor().await? == Some(initial), "failed checkpoint advanced progress");
            transaction.rollback().await?;
            let persisted = async {
                loop {
                    if store.bundle_scan_cursor().await?.is_none() {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                result = &mut running => bail!("scheduler exited before checkpoint retry: {result:?}"),
                result = timeout(RETRY_INTERVAL + Duration::from_secs(5), persisted) => result.context("checkpoint was not retried after unlocking")??,
            }
            Ok(())
        }.await;
        store.save_bundle_scan_cursor(original.as_ref()).await?;
        ensure!(
            store.bundle_scan_cursor().await? == original,
            "test cursor was not restored"
        );
        result
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires ar_io_rust_test; temporarily changes its bundle cursor and locks block_index_state"]
    async fn bundle_scheduler_survives_stalled_progress_reads() -> Result<()> {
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
        let mut config = Config::new(
            &source,
            "http://127.0.0.1:1",
            vec!["http://127.0.0.1:1".to_owned()],
            Duration::from_secs(5),
            1,
            1024,
        )?;
        config.index_bundle_start_height = i64::MAX as u64;
        let gateway = Gateway::new(config)?.with_database(&url).await?;
        let store = gateway.block_store.as_ref().unwrap();
        let original = store.bundle_scan_cursor().await?;
        let initial = BundleScan {
            boundary: 0,
            live: None,
            backfill: None,
        };
        store.save_bundle_scan_cursor(Some(&initial)).await?;
        let result = async {
            let admission = Admission::new(1024, 1, false);
            let _reservation = admission.reserve([1; 32], 0).unwrap();
            admission.track_scan([1; 32], 0, None);
            // Paused, the scheduler loads its cursor and waits before any scan read.
            admission.paused.store(true, Ordering::Relaxed);
            let (sender, _receiver) = mpsc::channel(1);
            let mut running = Box::pin(download_pending(&gateway, store, sender, &admission, None));
            tokio::select! {
                result = &mut running => bail!("scheduler exited while paused: {result:?}"),
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
            // Blocks even plain reads of the progress row, like a stalled database.
            let transaction = client.transaction().await?;
            transaction.batch_execute(
                "SET LOCAL lock_timeout='1s';
                 LOCK TABLE public.block_index_state IN ACCESS EXCLUSIVE MODE"
            ).await?;
            // Unpausing makes the scheduler re-read the live scan checkpoint.
            admission.paused.store(false, Ordering::Relaxed);
            admission.changed.notify_one();
            let failed = async {
                loop {
                    let message = admission.status.lock().last_failure.as_ref()
                        .map(|failure| failure["message"].clone());
                    if message.is_some_and(|message| message == "Couldn't read the bundle scan position") {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::select! {
                result = &mut running => bail!("scheduler exited on a stalled progress read: {result:?}"),
                result = timeout(Duration::from_secs(20), failed) => result.context("live scan checkpoint read did not time out")?,
            }
            transaction.rollback().await?;
            let persisted = async {
                loop {
                    if store.bundle_scan_cursor().await?.is_none() {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                result = &mut running => bail!("scheduler exited before recovering: {result:?}"),
                result = timeout(RETRY_INTERVAL + Duration::from_secs(10), persisted) => result.context("scheduler did not recover after unlocking")??,
            }
            Ok(())
        }.await;
        store.save_bundle_scan_cursor(original.as_ref()).await?;
        ensure!(
            store.bundle_scan_cursor().await? == original,
            "test cursor was not restored"
        );
        result
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires ar_io_rust_test; takes a temporary bundle-progress table lock"]
    async fn bundle_jobs_overlap_with_bounded_admission_and_cancel_cleanly() -> Result<()> {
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
        let gateway = Gateway::new(Config::new(
            &source,
            "http://127.0.0.1:1",
            vec!["http://127.0.0.1:1".to_owned()],
            Duration::from_secs(10),
            1,
            1024,
        )?)?
        .with_database(&url)
        .await?;
        let store = BlockStore::connect(&url).await?;
        let (sender, receiver) = mpsc::channel(INDEX_WORKERS + 1);
        let submitter = BundleSubmitter {
            sender,
            admission: Admission::new(1024 * 1024, INDEX_WORKERS + 1, false),
        };
        for id in 0..=INDEX_WORKERS as u8 {
            submitter.submit(&root(id, vec![0; 64].into()));
        }
        let admission = Arc::clone(&submitter.admission);
        assert_eq!(admission.state.lock().ids.len(), INDEX_WORKERS + 1);
        drop(submitter);
        let transaction = client.transaction().await?;
        transaction.batch_execute(
            "SET LOCAL lock_timeout='1s'; LOCK TABLE public.bundle_progress IN ACCESS EXCLUSIVE MODE"
        ).await?;
        let pid: i32 = transaction
            .query_one("SELECT pg_backend_pid()", &[])
            .await?
            .get(0);
        let mut running = Box::pin(run(
            Arc::new(gateway),
            store,
            Some(receiver),
            Arc::clone(&admission),
            None,
        ));
        admission.paused.store(true, Ordering::Relaxed);
        tokio::select! {
            result = &mut running => bail!("paused bundle worker exited: {result:?}"),
            _ = tokio::time::sleep(POLL_INTERVAL * 2) => {}
        }
        let blocked: i64 = transaction
            .query_one(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%WITH requested_tags%'",
                &[&pid],
            )
            .await?
            .get(0);
        assert_eq!(blocked, 0, "paused worker started queued bundle jobs");
        admission.paused.store(false, Ordering::Relaxed);
        let observe = async {
            let mut settling = None;
            loop {
                transaction
                    .query_one("SELECT pg_stat_clear_snapshot()", &[])
                    .await?;
                let count: i64 = transaction
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity
                     WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%WITH requested_tags%'",
                        &[&pid],
                    )
                    .await?
                    .get(0);
                ensure!(
                    count <= INDEX_WORKERS as i64,
                    "too many roots entered indexing"
                );
                if count == INDEX_WORKERS as i64 {
                    let start = settling.get_or_insert_with(Instant::now);
                    if start.elapsed() >= Duration::from_millis(50) {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            result = &mut running => bail!("indexing exited while completion reads were blocked: {result:?}"),
            result = timeout(Duration::from_secs(3), observe) => result.context("bundle roots did not overlap")??,
        }
        assert_eq!(admission.state.lock().ids.len(), INDEX_WORKERS + 1);
        drop(running);
        timeout(Duration::from_secs(1), async {
            while !admission.state.lock().ids.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("cancelled indexing jobs retained admission")?;
        assert!(admission.state.lock().ids.is_empty());
        assert_eq!(admission.state.lock().bytes, 0);
        transaction.rollback().await?;
        Ok(())
    }

    #[test]
    fn scheduled_roots_keep_request_slots_free_until_they_are_released() {
        let admission = Admission::new(128 * MAX_JSON_BYTES, 40, true);
        let mut scheduled: Vec<_> = (0..32)
            .map(|id| admission.reserve_scheduled([id; 32], 0).unwrap())
            .collect();
        for reservation in &mut scheduled {
            reservation.shrink(0).unwrap();
        }
        assert!(admission.reserve_scheduled([32; 32], 0).is_none());
        let requests: Vec<_> = (32..40)
            .map(|id| admission.reserve([id; 32], 1).unwrap())
            .collect();
        assert!(admission.reserve([40; 32], 1).is_none());
        drop(scheduled.pop());
        assert!(admission.reserve_scheduled([40; 32], 0).is_some());
        drop(requests);
    }

    #[test]
    fn scheduled_bytes_preserve_aggregate_request_headroom() {
        let admission = Admission::new(8 * MAX_JSON_BYTES, 40, true);
        let first = admission
            .reserve_scheduled([1; 32], MAX_JSON_BYTES)
            .unwrap();
        let second = admission
            .reserve_scheduled([2; 32], MAX_JSON_BYTES)
            .unwrap();
        assert!(admission.reserve_scheduled([3; 32], 0).is_none());
        let request = admission.reserve([4; 32], 4 * MAX_JSON_BYTES).unwrap();
        assert!(admission.reserve([5; 32], 1).is_none());
        drop(first);
        let next = admission
            .reserve_scheduled([3; 32], MAX_JSON_BYTES)
            .unwrap();
        assert!(admission.reserve_scheduled([6; 32], 0).is_none());
        drop((second, request, next));
        assert!(admission.reserve([7; 32], 8 * MAX_JSON_BYTES).is_some());
    }

    fn submitter(bytes: usize) -> (BundleSubmitter, mpsc::Receiver<Job>) {
        let (sender, receiver) = mpsc::channel(MAX_JOBS);
        (
            BundleSubmitter {
                sender,
                admission: Admission::new(bytes, MAX_JOBS, false),
            },
            receiver,
        )
    }

    fn root(id: u8, bytes: Content) -> Arc<VerifiedRoot> {
        Arc::new(VerifiedRoot {
            data: VerifiedData {
                content_length: bytes.len(),
                bytes,
                cache_hit: false,
                id: URL_SAFE_NO_PAD.encode([id; 32]),
                block_height: 1,
                block_hash: None,
                stable_anchor: true,
                content_type: "application/octet-stream".to_owned(),
                content_encoding: None,
                etag: String::new(),
                sha256: String::new(),
                indexing_root: None,
            },
            tags: bundle_tags(),
            facts: None,
        })
    }

    fn bundle_tags() -> Vec<Tag> {
        [("Bundle-Format", "binary"), ("Bundle-Version", "2.0.0")]
            .into_iter()
            .map(|(name, value)| Tag {
                name: URL_SAFE_NO_PAD.encode(name),
                value: URL_SAFE_NO_PAD.encode(value),
            })
            .collect()
    }

    #[tokio::test]
    async fn healthcheck_reports_worker_exit_without_indexing_age_limit() -> Result<()> {
        let (submitter, receiver) = submitter(1024);
        let (stop, stopped) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = stopped.recv();
            drop(receiver);
        });
        let mut gateway = Gateway::new(Config::new(
            "http://127.0.0.1:1",
            "http://127.0.0.1:1",
            vec!["http://127.0.0.1:1".to_owned()],
            Duration::from_millis(50),
            1,
            1024,
        )?)?;
        gateway.bundle_indexer = Some(submitter);
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let config = crate::server::ServerConfig::new(
            &address.to_string(),
            "",
            "http://127.0.0.1:1",
            "11111111111111111111111111111111",
            "11111111111111111111111111111111",
            1,
        )?;
        drop(listener);
        let server = tokio::spawn(crate::server::serve(gateway, config));
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()?;
        let url = format!("http://{address}/ar-io/healthcheck");
        let ready = timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(response) = client.get(&url).send().await {
                    break response;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        assert_eq!(ready.status(), reqwest::StatusCode::OK);
        assert_eq!(ready.json::<serde_json::Value>().await?["status"], "ok");
        stop.send(())?;
        worker.join().expect("worker thread panicked");
        let response = client.get(&url).send().await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            response.json::<serde_json::Value>().await?["status"],
            "unhealthy"
        );
        server.abort();
        Ok(())
    }

    #[test]
    fn chain_pause_rejects_new_bundles_and_preserves_active_jobs() {
        let (submitter, mut receiver) = submitter(4 * MAX_JSON_BYTES);
        let first = root(0, vec![0].into());
        let second = root(1, vec![0].into());
        submitter.submit(&first);
        let active = receiver.try_recv().unwrap();

        submitter.admission.paused.store(true, Ordering::Relaxed);
        submitter.submit(&second);
        assert!(receiver.try_recv().is_err());
        assert!(submitter.admission.reserve_scheduled([2; 32], 1).is_none());

        submitter.admission.paused.store(false, Ordering::Relaxed);
        submitter.submit(&first);
        assert!(receiver.try_recv().is_err());
        submitter.submit(&second);
        assert_eq!(receiver.try_recv().unwrap().reservation.id, [1; 32]);
        drop(active);
        submitter.submit(&first);
        assert_eq!(receiver.try_recv().unwrap().reservation.id, [0; 32]);
        assert!(submitter.admission.reserve_scheduled([2; 32], 1).is_some());
    }

    #[test]
    fn active_jobs_stay_deduplicated_and_count_toward_saturation() {
        let (submitter, mut receiver) = submitter(job_bytes(&root(0, vec![0].into())) * MAX_JOBS);
        submitter.submit(&root(0, vec![0].into()));
        let active = receiver.try_recv().unwrap();
        let JobContent::Complete(active_root) = &active.root else {
            panic!("request handoff was streamed")
        };
        submitter.submit(active_root);
        assert!(receiver.try_recv().is_err());
        for id in 1..MAX_JOBS as u8 {
            submitter.submit(&root(id, vec![0].into()));
        }
        submitter.submit(&root(8, vec![0].into()));
        assert_eq!(receiver.len(), MAX_JOBS - 1);
        drop(active);
        submitter.submit(&root(0, vec![0].into()));
        assert_eq!(receiver.len(), MAX_JOBS);
    }

    #[test]
    fn sliced_backing_and_scheduled_reservations_share_the_byte_ceiling() -> Result<()> {
        let memory = Content::from(vec![0; 8]);
        let first = root(0, memory.slice(0..1)?);
        let second = root(2, vec![0].into());
        let (submitter, mut receiver) = submitter(job_bytes(&first) + job_bytes(&second));
        submitter.submit(&first);
        let active = receiver.try_recv().unwrap();
        let mut scheduled = submitter.admission.reserve([1; 32], 2).unwrap();
        submitter.submit(&second);
        assert!(receiver.try_recv().is_err());
        scheduled.shrink(0)?;
        submitter.submit(&second);
        assert_eq!(receiver.len(), 1);
        drop(active);
        drop(scheduled);
        drop(receiver.try_recv().unwrap());

        let file = tempfile::tempfile()?;
        file.set_len(submitter.admission.max_bytes as u64)?;
        let persistent = Content::persistent(
            file,
            [0; 32],
            submitter.admission.max_bytes,
            Arc::new(tempfile::tempfile()?),
        );
        submitter.submit(&root(3, persistent.slice(0..1)?));
        assert!(receiver.try_recv().is_err());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_receiver_releases_spooled_roots_and_rejects_late_submits() -> Result<()> {
        let (submitter, mut receiver) = submitter(16 * 1024);
        let budget = Arc::new(SpoolBudget::new(8));
        let mut writer = ContentWriter::new(8, 0, Arc::clone(&budget)).await?;
        writer.write(b"12345678").await?;
        let (content, _) = writer.finish().await?;
        let first = root(0, content);
        submitter.submit(&first);
        submitter.submit(&root(1, first.data.bytes.clone()));
        drop(first);
        assert!(ContentWriter::new(8, 0, Arc::clone(&budget)).await.is_err());
        let active = receiver.try_recv().unwrap();
        drop(receiver);
        assert!(ContentWriter::new(8, 0, Arc::clone(&budget)).await.is_err());
        drop(active);
        let writer = ContentWriter::new(8, 0, budget).await?;
        drop(writer);
        submitter.submit(&root(2, vec![0].into()));
        let reservation = submitter.admission.reserve([2; 32], 16).unwrap();
        drop(reservation);
        Ok(())
    }

    #[test]
    fn admission_charges_metadata_and_preserves_request_room() {
        let bundle = root(0, vec![0; 1024].into());
        let (too_small, mut rejected) = submitter(bundle.data.bytes.len());
        too_small.submit(&bundle);
        assert!(rejected.try_recv().is_err());

        let mut with_facts = root(1, vec![0; 1024].into());
        let capacity = job_bytes(&with_facts) + 4096;
        Arc::get_mut(&mut with_facts).unwrap().facts = Some(crate::indexer::RootFacts {
            block_hash: [0; 48],
            timestamp: 0,
            transaction_ids: vec![vec![0; 32]; 256],
            object: crate::database::ObjectMetadata {
                id: vec![1; 32],
                kind: 0,
                signature: Vec::new(),
                anchor: Vec::new(),
                owner_address: Vec::new(),
                owner_public_key: Vec::new(),
                target: Vec::new(),
                data_size: 1024,
                content_type: None,
                content_encoding: None,
                signature_type: 1,
                format: Some(2),
                quantity: None,
                reward: None,
                denomination: None,
                data_root: None,
                tags: Vec::new(),
            },
        });
        let (bounded, mut rejected) = submitter(capacity);
        bounded.submit(&with_facts);
        assert!(rejected.try_recv().is_err());

        let (submitter, mut receiver) = submitter(4 * MAX_JSON_BYTES);
        let scheduled = submitter
            .admission
            .reserve_scheduled([9; 32], MAX_JSON_BYTES)
            .unwrap();
        submitter.submit(&bundle);
        let requested = receiver
            .try_recv()
            .expect("scheduled fetch blocked a request handoff");
        let JobContent::Complete(requested_root) = &requested.root else {
            panic!("request handoff was streamed")
        };
        assert_eq!(
            requested_root.data.bytes.memory_bytes().unwrap().as_ref(),
            &[0; 1024]
        );
        assert!(
            submitter
                .admission
                .reserve([8; 32], 4 * MAX_JSON_BYTES)
                .is_none()
        );
        drop(requested);
        drop(scheduled);
    }

    #[tokio::test]
    async fn memory_cached_child_retries_a_rejected_parent_handoff() -> Result<()> {
        let parent = root(0, b"parent bytes".to_vec().into());
        let (submitter, mut receiver) = submitter(job_bytes(&parent));
        let occupied = submitter
            .admission
            .reserve([9; 32], submitter.admission.max_bytes)
            .unwrap();
        let mut gateway = Gateway::new(Config::new(
            "http://127.0.0.1:1",
            "http://127.0.0.1:1",
            vec!["http://127.0.0.1:1".to_owned()],
            Duration::from_millis(50),
            1,
            1024,
        )?)?;
        gateway.bundle_indexer = Some(submitter);
        let mut child = parent.verified();
        child.id = URL_SAFE_NO_PAD.encode([1; 32]);
        child.bytes = child.bytes.slice(0..6)?;
        child.content_length = 6;
        gateway
            .cache
            .lock()
            .unwrap()
            .insert(child.clone(), 1, child.cache_bytes());
        assert_eq!(
            gateway
                .retrieve(&child.id)
                .await?
                .bytes
                .read_all(6)
                .await?
                .as_ref(),
            b"parent"
        );
        assert!(receiver.try_recv().is_err());
        drop(occupied);
        assert!(gateway.retrieve(&child.id).await?.cache_hit);
        let job = receiver
            .try_recv()
            .expect("RAM cache hit did not retry its parent");
        let JobContent::Complete(root) = &job.root else {
            panic!("request handoff was streamed")
        };
        assert_eq!(root.data.id, parent.data.id);
        assert_eq!(
            root.data.bytes.read_all(12).await?.as_ref(),
            b"parent bytes"
        );
        Ok(())
    }
}
