use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Copy)]
#[repr(usize)]
pub(crate) enum Stage {
    ChunkGlobalAdmission,
    ChunkOriginAdmission,
    ChunkHeaders,
    ChunkBody,
    CpuAdmission,
    CpuDispatch,
    CpuExecution,
    Traversal,
    Persistence,
    TransactionPending,
    TransactionAnchor,
    TransactionAdmission,
    TransactionFetch,
    TransactionHeaders,
    TransactionBody,
    TransactionQueueSend,
    TransactionQueueWait,
    MetadataAdmission,
    MetadataObjects,
    DictionaryLookup,
    DictionaryLocks,
    DictionaryWrite,
    TagWrite,
    BundlePlacement,
    MetadataCommit,
    TagInsert,
    TagCompare,
    Policy,
    NameResolution,
    Retrieval,
    DbRoundTrip,
    Descriptor,
    RangeCoverage,
    Anchor,
    ChunkLookup,
    DiskRead,
    ChunkProof,
    OffsetHeaders,
    ResponseBuild,
}
const STAGES: [&str; 39] = [
    "chunk_global_admission",
    "chunk_origin_admission",
    "chunk_headers",
    "chunk_body",
    "cpu_admission",
    "cpu_dispatch",
    "cpu_execution",
    "traversal",
    "persistence",
    "transaction_pending",
    "transaction_anchor",
    "transaction_admission",
    "transaction_fetch",
    "transaction_headers",
    "transaction_body",
    "transaction_queue_send",
    "transaction_queue_wait",
    "metadata_admission",
    "metadata_objects",
    "dictionary_lookup",
    "dictionary_locks",
    "dictionary_write",
    "tag_write",
    "bundle_placement",
    "metadata_commit",
    "tag_insert",
    "tag_compare",
    "policy",
    "name_resolution",
    "retrieval",
    "db_round_trip",
    "descriptor",
    "range_coverage",
    "anchor",
    "chunk_lookup",
    "disk_read",
    "chunk_proof",
    "offset_headers",
    "response_build",
];

#[derive(Default)]
struct Counter {
    elapsed: Duration,
    started: u64,
    completed: u64,
    failed: u64,
    cancelled: u64,
    active: u32,
    peak_active: u32,
    bytes: u64,
}

struct State {
    updated: Instant,
    phases: [Duration; 3],
    phase: usize,
    outcome: &'static str,
    origins: std::collections::BTreeMap<String, Counter>,
    counters: [Counter; STAGES.len()],
    data_size: Option<u128>,
    last_progress: Instant,
}

pub(crate) struct Profile {
    attempt: u64,
    started_at_us: u64,
    root: String,
    log_prefix: &'static str,
    state: Mutex<State>,
    downloaded_bytes: Option<Arc<AtomicU64>>,
}

#[derive(Serialize)]
pub(crate) struct LiveBundle<'a> {
    pub(crate) id: &'a str,
    pub(crate) data_size: Option<u128>,
    pub(crate) phase: &'static str,
    pub(crate) activity: &'static str,
    pub(crate) outcome: &'static str,
    pub(crate) elapsed_seconds: f64,
    pub(crate) progress_age_seconds: f64,
    pub(crate) downloaded_bytes: u64,
    pub(crate) downloading: bool,
    pub(crate) verifying: bool,
    pub(crate) persisting: bool,
}

tokio::task_local! {
    static CURRENT: Arc<Profile>;
}

pub(crate) fn current() -> Option<Arc<Profile>> {
    CURRENT
        .try_with(Arc::clone)
        .ok()
        .filter(|profile| profile.state.lock().outcome == "running")
}

pub(crate) async fn scope<T>(profile: Option<Arc<Profile>>, future: impl Future<Output = T>) -> T {
    match profile {
        Some(profile) => CURRENT.scope(profile, future).await,
        None => future.await,
    }
}

impl State {
    fn update(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.updated);
        if self.outcome == "running" {
            self.phases[self.phase] += elapsed;
        }
        for counter in self.counters.iter_mut().chain(self.origins.values_mut()) {
            counter.elapsed += elapsed * counter.active;
        }
        self.updated = now;
    }
}

impl Profile {
    pub(crate) fn new(root: String, downloaded_bytes: Option<Arc<AtomicU64>>) -> Arc<Self> {
        Self::with_prefix(root, "bundle_profile", downloaded_bytes)
    }

    pub(crate) fn transaction_window(range: String) -> Arc<Self> {
        Self::with_prefix(range, "transaction_profile", None)
    }

    pub(crate) fn diagnostic() -> Arc<Self> {
        Self::with_prefix("diagnostic".to_owned(), "diagnostic_profile", None)
    }

    pub(crate) fn http(route: &str) -> Arc<Self> {
        Self::with_prefix(route.to_owned(), "http_profile", None)
    }

    pub(crate) fn is_http(&self) -> bool {
        self.log_prefix == "http_profile"
    }

    fn with_prefix(
        root: String,
        log_prefix: &'static str,
        downloaded_bytes: Option<Arc<AtomicU64>>,
    ) -> Arc<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Arc::new(Self {
            attempt: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            started_at_us: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros() as u64,
            root,
            log_prefix,
            downloaded_bytes,
            state: Mutex::new(State {
                updated: Instant::now(),
                phases: [Duration::ZERO; 3],
                phase: 0,
                outcome: "running",
                counters: std::array::from_fn(|_| Counter::default()),
                origins: Default::default(),
                data_size: None,
                last_progress: Instant::now(),
            }),
        })
    }

    pub(crate) fn set_size(&self, size: u128) {
        self.state.lock().data_size = Some(size);
    }

    pub(crate) fn live_snapshot(&self) -> LiveBundle<'_> {
        let mut state = self.state.lock();
        state.update();
        let active = |stage: Stage| state.counters[stage as usize].active > 0;
        let downloading = active(Stage::ChunkHeaders) || active(Stage::ChunkBody);
        let verifying = active(Stage::CpuExecution)
            || active(Stage::CpuAdmission)
            || active(Stage::CpuDispatch);
        let persisting = active(Stage::Persistence);
        let phase = ["queued", "preparing", "processing"][state.phase];
        LiveBundle {
            id: &self.root,
            data_size: state.data_size,
            phase,
            activity: if state.phase == 0 {
                "queued"
            } else if persisting {
                "persisting"
            } else if downloading {
                "downloading"
            } else if verifying || active(Stage::Traversal) {
                "verifying"
            } else {
                phase
            },
            outcome: state.outcome,
            elapsed_seconds: state.phases.iter().sum::<Duration>().as_secs_f64(),
            progress_age_seconds: state.last_progress.elapsed().as_secs_f64(),
            downloaded_bytes: state.counters[Stage::ChunkBody as usize].bytes,
            downloading,
            verifying,
            persisting,
        }
    }

    pub(crate) fn phase(&self, phase: usize) {
        let mut state = self.state.lock();
        state.update();
        state.phase = phase;
    }

    pub(crate) fn finish(&self, outcome: &'static str) {
        let mut state = self.state.lock();
        state.update();
        if state.outcome == "running" {
            state.outcome = outcome;
        }
    }

    pub(crate) fn snapshot(&self, event: &str) -> Value {
        let mut state = self.state.lock();
        state.update();
        let stages: serde_json::Map<String, Value> = STAGES
            .iter()
            .zip(&state.counters)
            .take(if self.is_http() { STAGES.len() } else { Stage::Policy as usize })
            .filter(|(_, c)| !self.is_http() || c.started > 0)
            .map(|(name, counter)| ((*name).to_owned(), counter))
            .chain(state.origins.iter().filter(|_| !self.is_http()).map(|(origin, counter)| (format!("origin:{origin}"), counter)))
            .map(|(name, c)| (name, json!({
                "elapsed_us": c.elapsed.as_micros() as u64,
                "started": c.started, "completed": c.completed, "failed": c.failed,
                "cancelled": c.cancelled, "active": c.active, "peak_active": c.peak_active, "bytes": c.bytes
            })))
            .collect();
        if self.is_http() {
            return json!({
                "attempt": self.attempt, "root": self.root, "outcome": state.outcome,
                "elapsed_us": state.phases.iter().sum::<Duration>().as_micros() as u64,
                "headers_us": state.phases[1].as_micros() as u64,
                "body_us": state.phases[2].as_micros() as u64,
                "stages": stages,
            });
        }
        json!({"attempt": self.attempt, "root": self.root, "event": event,
            "started_at_us": self.started_at_us,
            "at_us": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_micros() as u64,
            "elapsed_us": state.phases.iter().sum::<Duration>().as_micros() as u64,
            "phase": if state.outcome == "running" { ["queued", "preparing", "processing"][state.phase] } else { "finished" },
            "outcome": state.outcome,
            "phases_us": {"queued": state.phases[0].as_micros() as u64,
                "preparing": state.phases[1].as_micros() as u64, "processing": state.phases[2].as_micros() as u64},
            "stages": stages})
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        // HTTP clients may stop polling after Content-Length bytes, before EOF.
        self.finish(if self.is_http() {
            "released"
        } else {
            "cancelled"
        });
        eprintln!("{} {}", self.log_prefix, self.snapshot("finished"));
    }
}

pub(crate) struct Timer {
    profile: Arc<Profile>,
    key: CounterKey,
    outcome: Option<bool>,
    bytes: u64,
}

enum CounterKey {
    Stage(Stage),
    Origin(String),
}

impl State {
    fn counter(&mut self, key: &CounterKey) -> &mut Counter {
        match key {
            CounterKey::Stage(stage) => &mut self.counters[*stage as usize],
            CounterKey::Origin(origin) => self.origins.entry(origin.clone()).or_default(),
        }
    }
}

pub(crate) fn start_origin(source: &str) -> Option<Timer> {
    let profile = current()?;
    let origin = reqwest::Url::parse(source)
        .ok()?
        .origin()
        .ascii_serialization();
    start_counter(&Some(profile), CounterKey::Origin(origin))
}

pub(crate) fn verified_chunk(source: &str, bytes: usize) {
    if let (Some(profile), Ok(url)) = (current(), reqwest::Url::parse(source)) {
        let mut state = profile.state.lock();
        state
            .origins
            .entry(url.origin().ascii_serialization())
            .or_default()
            .bytes += bytes as u64;
        if bytes > 0 {
            state.last_progress = Instant::now();
        }
    }
}

pub(crate) fn start(stage: Stage) -> Option<Timer> {
    start_for(&current(), stage)
}

// Already-dispatched blocking work can start after its root is cancelled.
pub(crate) fn start_for(profile: &Option<Arc<Profile>>, stage: Stage) -> Option<Timer> {
    start_counter(profile, CounterKey::Stage(stage))
}

fn start_counter(profile: &Option<Arc<Profile>>, key: CounterKey) -> Option<Timer> {
    let profile = profile.as_ref()?;
    {
        let mut state = profile.state.lock();
        state.update();
        let counter = state.counter(&key);
        counter.started += 1;
        counter.active += 1;
        counter.peak_active = counter.peak_active.max(counter.active);
    }
    Some(Timer {
        profile: Arc::clone(profile),
        key,
        outcome: None,
        bytes: 0,
    })
}

impl Timer {
    pub(crate) fn add_bytes(&self, bytes: u64) {
        let mut state = self.profile.state.lock();
        state.counter(&self.key).bytes += bytes;
        if bytes > 0 {
            state.last_progress = Instant::now();
            if matches!(self.key, CounterKey::Stage(Stage::ChunkBody))
                && let Some(total) = &self.profile.downloaded_bytes
            {
                total.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn finish(mut self, success: bool, bytes: u64) {
        self.outcome = Some(success);
        self.bytes = bytes;
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        let mut state = self.profile.state.lock();
        state.update();
        if self.bytes > 0
            || (self.outcome == Some(true)
                && matches!(
                    self.key,
                    CounterKey::Stage(Stage::CpuExecution | Stage::Traversal | Stage::Persistence)
                ))
        {
            state.last_progress = Instant::now();
        }
        if self.bytes > 0
            && matches!(self.key, CounterKey::Stage(Stage::ChunkBody))
            && let Some(total) = &self.profile.downloaded_bytes
        {
            total.fetch_add(self.bytes, Ordering::Relaxed);
        }
        let counter = state.counter(&self.key);
        counter.active -= 1;
        counter.bytes += self.bytes;
        match self.outcome {
            Some(true) => counter.completed += 1,
            Some(false) => counter.failed += 1,
            None => counter.cancelled += 1,
        }
    }
}

pub(crate) async fn measure<T>(
    stage: Stage,
    future: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let timer = start(stage);
    let result = future.await;
    if let Some(timer) = timer {
        timer.finish(result.is_ok(), 0);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_snapshot_reports_progress_without_exposing_origins() {
        let total = Arc::new(AtomicU64::new(0));
        let profile = Profile::new("public-bundle-id".into(), Some(Arc::clone(&total)));
        profile.phase(2);
        profile.state.lock().last_progress -= Duration::from_secs(60);
        let before = profile.live_snapshot().progress_age_seconds;
        scope(Some(Arc::clone(&profile)), async {
            let _origin = start_origin("http://user:secret@private.invalid:1984").unwrap();
            let body = start(Stage::ChunkBody).unwrap();
            body.add_bytes(25);
            let sample = profile.live_snapshot();
            assert_eq!(sample.activity, "downloading");
            assert!(sample.progress_age_seconds < before);
            let public = serde_json::to_string(&sample).unwrap();
            assert!(
                !public.contains("private.invalid")
                    && !public.contains("secret")
                    && !public.contains("origin")
            );
            body.finish(false, 0);
            let persistence = start(Stage::Persistence).unwrap();
            assert_eq!(profile.live_snapshot().activity, "persisting");
            persistence.finish(true, 0);
        })
        .await;
        drop(profile);
        assert_eq!(total.load(Ordering::Relaxed), 25);
    }

    #[tokio::test]
    async fn failed_chunk_body_retains_received_bytes() -> anyhow::Result<()> {
        let app = axum::Router::new().fallback(|| async { "{bad}\r\n" });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let total = Arc::new(AtomicU64::new(0));
        let profile = Profile::new("body-failure-test".to_owned(), Some(Arc::clone(&total)));
        scope(Some(Arc::clone(&profile)), async {
            let response = reqwest::Client::new().get(url).send().await?;
            assert!(crate::read_chunk_response(response, false).await.is_err());
            Ok::<_, anyhow::Error>(())
        })
        .await?;
        let sample = profile.snapshot("sample");
        assert_eq!(sample["stages"]["chunk_body"]["failed"], 1);
        assert_eq!(sample["stages"]["chunk_body"]["active"], 0);
        assert_eq!(sample["stages"]["chunk_body"]["bytes"], 7);
        assert_eq!(total.load(Ordering::Relaxed), 7);
        Ok(())
    }

    #[tokio::test]
    async fn active_overlap_failures_and_cancelled_work_are_accounted() {
        let profile = Profile::new("timing-test".to_owned(), None);
        scope(Some(Arc::clone(&profile)), async {
            let first = start(Stage::ChunkBody).unwrap();
            let second = start(Stage::ChunkBody).unwrap();
            profile.state.lock().updated -= Duration::from_secs(2);
            let snapshot = profile.snapshot("sample");
            assert!(
                snapshot["stages"]["chunk_body"]["elapsed_us"]
                    .as_u64()
                    .unwrap()
                    >= 4_000_000
            );
            assert_eq!(snapshot["stages"]["chunk_body"]["active"], 2);
            first.finish(true, 12);
            drop(second);
            assert!(
                measure::<()>(Stage::ChunkHeaders, async {
                    anyhow::bail!("source failed")
                })
                .await
                .is_err()
            );
            let pending = measure::<()>(Stage::Persistence, std::future::pending());
            let mut pending = Box::pin(pending);
            std::future::poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            drop(pending);
            assert_eq!(crate::cpu_work(|| Ok(7)).await.unwrap(), 7);
        })
        .await;
        profile.phase(1);
        profile.finish("failed");
        let snapshot = profile.snapshot("finished");
        assert_eq!(snapshot["stages"]["chunk_body"]["completed"], 1);
        assert_eq!(snapshot["stages"]["chunk_body"]["cancelled"], 1);
        assert_eq!(snapshot["stages"]["chunk_body"]["bytes"], 12);
        assert_eq!(snapshot["stages"]["chunk_body"]["active"], 0);
        assert_eq!(snapshot["stages"]["chunk_body"]["peak_active"], 2);
        assert_eq!(snapshot["stages"]["chunk_headers"]["failed"], 1);
        assert_eq!(snapshot["stages"]["persistence"]["cancelled"], 1);
        assert_eq!(snapshot["stages"]["cpu_execution"]["completed"], 1);
        assert_eq!(snapshot["stages"]["cpu_dispatch"]["completed"], 1);
        assert_eq!(snapshot["outcome"], "failed");
        scope(Some(profile), async {
            assert!(start(Stage::Traversal).is_none());
        })
        .await;
    }
}
