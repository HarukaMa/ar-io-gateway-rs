use std::{
    collections::HashMap,
    hash::Hash,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{http::StatusCode, response::Response};
use parking_lot::Mutex;
use serde::Serialize;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, broadcast},
    time::{MissedTickBehavior, interval},
};

use super::error_response;
use crate::{ChunkResponse, Gateway, RetrievalFailure, VerifiedData};

#[derive(Clone, Copy, Debug)]
pub(super) enum RequestClass {
    Arns,
    Content,
    Chunk,
    Other,
}

#[derive(Debug, Default, Serialize)]
struct Occupancy {
    current: usize,
    peak: usize,
}

impl Occupancy {
    fn enter(&mut self) {
        self.current += 1;
        self.peak = self.peak.max(self.current);
    }

    fn next_period(&self) -> Self {
        Self {
            current: self.current,
            peak: self.current,
        }
    }
}

#[derive(Debug, Default, Serialize)]
struct ClassStats {
    #[serde(flatten)]
    occupancy: Occupancy,
    admitted: u64,
    rejected_shared: u64,
    retrieval_callers: u64,
    retrieval_joins: u64,
    followers: Occupancy,
    unique_retrievals: Occupancy,
    detached_succeeded: u64,
    detached_failed: u64,
    retained: Occupancy,
    retained_started: u64,
    retained_released: u64,
    released_retention_us: u64,
}

impl ClassStats {
    fn next_period(&self) -> Self {
        Self {
            occupancy: self.occupancy.next_period(),
            followers: self.followers.next_period(),
            unique_retrievals: self.unique_retrievals.next_period(),
            retained: self.retained.next_period(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Default, Serialize)]
struct Stats {
    shared: Occupancy,
    rejected_chunk_cap: u64,
    arns: ClassStats,
    content: ClassStats,
    chunk: ClassStats,
    other: ClassStats,
}

impl Stats {
    fn class(&mut self, class: RequestClass) -> &mut ClassStats {
        match class {
            RequestClass::Arns => &mut self.arns,
            RequestClass::Content => &mut self.content,
            RequestClass::Chunk => &mut self.chunk,
            RequestClass::Other => &mut self.other,
        }
    }

    fn take_period(&mut self) -> Option<Self> {
        if self.shared.peak == 0
            && self.rejected_chunk_cap == 0
            && [&self.arns, &self.content, &self.chunk, &self.other]
                .iter()
                .all(|class| class.rejected_shared == 0)
        {
            return None;
        }
        let next = Self {
            shared: self.shared.next_period(),
            arns: self.arns.next_period(),
            content: self.content.next_period(),
            chunk: self.chunk.next_period(),
            other: self.other.next_period(),
            ..Self::default()
        };
        Some(std::mem::replace(self, next))
    }
}

pub(super) struct Admission {
    limit: usize,
    chunk_limit: usize,
    pub(super) shared: Arc<Semaphore>,
    pub(super) chunks: Arc<Semaphore>,
    stats: Arc<Mutex<Stats>>,
    pub(super) content_work: Flights<String, VerifiedData>,
    pub(super) chunk_work: Flights<u128, ChunkResponse>,
}

impl Admission {
    pub(super) fn new(limit: usize) -> Self {
        let chunk_limit = (limit / 2).max(1);
        Self {
            limit,
            chunk_limit,
            shared: Arc::new(Semaphore::new(limit)),
            chunks: Arc::new(Semaphore::new(chunk_limit)),
            stats: Arc::default(),
            content_work: Flights::default(),
            chunk_work: Flights::default(),
        }
    }

    pub(super) fn acquire(&self, class: RequestClass) -> Result<RequestPermit, Response> {
        let unavailable = || error_response(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable");
        // Keep the two nonblocking acquisitions and their accounting in one snapshot.
        let mut stats = self.stats.lock();
        let Ok(shared) = self.shared.clone().try_acquire_owned() else {
            stats.class(class).rejected_shared += 1;
            drop(stats);
            return Err(unavailable());
        };
        let chunk = if matches!(class, RequestClass::Chunk) {
            let Ok(chunk) = self.chunks.clone().try_acquire_owned() else {
                stats.rejected_chunk_cap += 1;
                drop(shared);
                drop(stats);
                return Err(unavailable());
            };
            Some(chunk)
        } else {
            None
        };
        stats.shared.enter();
        let counters = stats.class(class);
        counters.occupancy.enter();
        counters.admitted += 1;
        Ok(RequestPermit {
            slots: Some((shared, chunk)),
            stats: self.stats.clone(),
            class,
            retrieval: None,
        })
    }

    pub(super) fn snapshot(&self, period: Duration) -> Option<serde_json::Value> {
        let stats = self.stats.lock().take_period()?;
        Some(serde_json::json!({
            "period_ms": period.as_millis(),
            "shared_limit": self.limit,
            "chunk_limit": self.chunk_limit,
            "stats": stats,
        }))
    }

    pub(super) async fn log_periods(&self, gateway: &Gateway) {
        let mut ticks = interval(Duration::from_secs(30));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        ticks.tick().await;
        let mut start = Instant::now();
        loop {
            ticks.tick().await;
            let now = Instant::now();
            if let Some(snapshot) = self.snapshot(now - start) {
                eprintln!("http admission: {snapshot}");
            }
            start = now;
            if let Some(stats) = gateway.take_http_cache_stats() {
                eprintln!("http cache: {stats}");
            }
        }
    }
}

type Outcome<T> = Result<T, RetrievalFailure>;
type Flights<K, T> = Arc<Mutex<HashMap<K, broadcast::Sender<Outcome<T>>>>>;

struct Leader<K: Eq + Hash, T> {
    flights: Flights<K, T>,
    key: K,
    permit: Option<RequestPermit>,
}

impl<K: Eq + Hash, T> Leader<K, T> {
    fn finish(&mut self, success: bool) -> (broadcast::Sender<Outcome<T>>, RequestPermit) {
        let sender = self.flights.lock().remove(&self.key).unwrap();
        let permit = self.permit.take().unwrap();
        {
            let mut stats = permit.stats.lock();
            let counters = stats.class(permit.class);
            counters.unique_retrievals.current -= 1;
            if success {
                counters.detached_succeeded += 1;
            } else {
                counters.detached_failed += 1;
            }
        }
        (sender, permit)
    }
}

impl<K: Eq + Hash, T> Drop for Leader<K, T> {
    fn drop(&mut self) {
        if self.permit.is_some() {
            // A panic or task shutdown closes the channel and wakes all followers.
            self.finish(false);
        }
    }
}

struct Follower<'a>(&'a RequestPermit);

impl Drop for Follower<'_> {
    fn drop(&mut self) {
        self.0.stats.lock().class(self.0.class).followers.current -= 1;
    }
}

// Only a leader transfers its permit to detached work. Each follower waits in
// its handler and keeps its own permit for the response, or drops it on cancel.
pub(super) async fn run_detached<K, T>(
    flights: &Flights<K, T>,
    key: K,
    mut permit: RequestPermit,
    work: impl Future<Output = anyhow::Result<T>> + Send + 'static,
) -> anyhow::Result<(anyhow::Result<T>, RequestPermit)>
where
    K: Eq + Hash + Clone + Send + 'static,
    T: Clone + Send + 'static,
{
    let follower = {
        let mut flights = flights.lock();
        let mut stats = permit.stats.lock();
        let counters = stats.class(permit.class);
        counters.retrieval_callers += 1;
        if let Some(sender) = flights.get(&key) {
            counters.retrieval_joins += 1;
            counters.followers.enter();
            Some(sender.subscribe())
        } else {
            counters.unique_retrievals.enter();
            flights.insert(key.clone(), broadcast::Sender::new(1));
            None
        }
    };
    if let Some(mut receiver) = follower {
        let waiting = Follower(&permit);
        drop(work);
        let result = receiver.recv().await?;
        drop(waiting);
        return Ok((result.map_err(Into::into), permit));
    }

    let handler = permit.watch_handler();
    let mut leader = Leader {
        flights: flights.clone(),
        key,
        permit: Some(permit),
    };
    let task = tokio::spawn(async move {
        let result = work.await;
        let (sender, permit) = leader.finish(result.is_ok());
        if sender.receiver_count() == 0 {
            return (result, permit);
        }
        let shared = result.map_err(RetrievalFailure::from);
        let _ = sender.send(shared.clone());
        (shared.map_err(anyhow::Error::from), permit)
    });
    Ok(handler.join(task).await?)
}

#[derive(Debug)]
pub(super) struct RequestPermit {
    slots: Option<(OwnedSemaphorePermit, Option<OwnedSemaphorePermit>)>,
    stats: Arc<Mutex<Stats>>,
    class: RequestClass,
    retrieval: Option<Arc<Mutex<Retrieval>>>,
}

#[derive(Debug)]
enum Retrieval {
    Waiting,
    Retained(Instant),
    Released,
}

impl RequestPermit {
    pub(super) fn watch_handler(&mut self) -> HandlerWait {
        let retrieval = Arc::new(Mutex::new(Retrieval::Waiting));
        self.retrieval = Some(retrieval.clone());
        HandlerWait {
            stats: self.stats.clone(),
            class: self.class,
            retrieval,
            completed: false,
        }
    }
}

impl Drop for RequestPermit {
    fn drop(&mut self) {
        let mut stats = self.stats.lock();
        drop(self.slots.take());
        stats.shared.current -= 1;
        let counters = stats.class(self.class);
        counters.occupancy.current -= 1;
        if let Some(retrieval) = &self.retrieval {
            let previous = std::mem::replace(&mut *retrieval.lock(), Retrieval::Released);
            if let Retrieval::Retained(start) = previous {
                counters.retained.current -= 1;
                counters.retained_released += 1;
                counters.released_retention_us += start.elapsed().as_micros() as u64;
            }
        }
    }
}

// Dropping the handler's wait is observable; why it was dropped is not.
pub(super) struct HandlerWait {
    stats: Arc<Mutex<Stats>>,
    class: RequestClass,
    retrieval: Arc<Mutex<Retrieval>>,
    completed: bool,
}

impl HandlerWait {
    pub(super) async fn join<T>(
        mut self,
        task: tokio::task::JoinHandle<T>,
    ) -> Result<T, tokio::task::JoinError> {
        let result = task.await;
        self.completed = true;
        result
    }
}

impl Drop for HandlerWait {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let mut stats = self.stats.lock();
        let mut retrieval = self.retrieval.lock();
        if matches!(*retrieval, Retrieval::Waiting) {
            *retrieval = Retrieval::Retained(Instant::now());
            let counters = stats.class(self.class);
            counters.retained.enter();
            counters.retained_started += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_separates_caps_and_carries_only_live_occupancy() {
        let admission = Admission::new(2);
        let period = Duration::from_secs(30);
        assert!(admission.snapshot(period).is_none());
        let chunk = admission.acquire(RequestClass::Chunk).unwrap();
        assert!(admission.acquire(RequestClass::Chunk).is_err());
        let arns = admission.acquire(RequestClass::Arns).unwrap();
        assert!(admission.acquire(RequestClass::Chunk).is_err());
        assert!(admission.acquire(RequestClass::Arns).is_err());
        drop(chunk);
        let snapshot = admission.snapshot(period).unwrap();
        assert_eq!(snapshot["period_ms"], 30000);
        assert_eq!(snapshot["shared_limit"], 2);
        assert_eq!(snapshot["chunk_limit"], 1);
        let stats = &snapshot["stats"];
        assert_eq!(stats["shared"]["current"], 1);
        assert_eq!(stats["shared"]["peak"], 2);
        assert_eq!(stats["rejected_chunk_cap"], 1);
        assert_eq!(stats["chunk"]["admitted"], 1);
        assert_eq!(stats["chunk"]["rejected_shared"], 1);
        assert_eq!(stats["arns"]["rejected_shared"], 1);
        drop(arns);
        let snapshot = admission.snapshot(period).unwrap();
        let stats = &snapshot["stats"];
        assert_eq!(stats["shared"]["current"], 0);
        assert_eq!(stats["shared"]["peak"], 1);
        assert_eq!(stats["arns"]["peak"], 1);
        assert_eq!(stats["arns"]["admitted"], 0);
        assert_eq!(stats["arns"]["rejected_shared"], 0);
        assert_eq!(stats["chunk"]["peak"], 0);
        assert_eq!(stats["rejected_chunk_cap"], 0);
        assert!(admission.snapshot(period).is_none());
    }

    #[tokio::test]
    async fn flights_isolate_keys_and_retry_after_failure_or_panic() {
        let admission = Admission::new(3);
        let flights: Flights<u8, u8> = Default::default();
        let permit = || admission.acquire(RequestClass::Content).unwrap();
        let (release, wait) = tokio::sync::oneshot::channel();
        let mut first = Box::pin(run_detached(&flights, 1, permit(), async move {
            wait.await.unwrap();
            Err(crate::UnconfirmedNotFound.into())
        }));
        assert!(futures_util::poll!(first.as_mut()).is_pending());
        let mut follower = Box::pin(run_detached(&flights, 1, permit(), async {
            panic!("duplicate retrieval")
        }));
        assert!(futures_util::poll!(follower.as_mut()).is_pending());
        let other = run_detached(&flights, 2, permit(), async { Ok(2) }).await;
        assert_eq!(other.unwrap().0.unwrap(), 2);
        release.send(()).unwrap();
        for outcome in [first.await, follower.await] {
            let error = outcome.unwrap().0.unwrap_err();
            assert!(error.is::<crate::UnconfirmedNotFound>());
        }

        let mut panic = Box::pin(run_detached(&flights, 1, permit(), async {
            panic!("leader failed")
        }));
        assert!(futures_util::poll!(panic.as_mut()).is_pending());
        let mut follower = Box::pin(run_detached(&flights, 1, permit(), async { Ok(0) }));
        assert!(futures_util::poll!(follower.as_mut()).is_pending());
        assert!(panic.await.is_err());
        assert!(follower.await.is_err());
        let retry = run_detached(&flights, 1, permit(), async { Ok(3) }).await;
        assert_eq!(retry.unwrap().0.unwrap(), 3);
        assert!(flights.lock().is_empty());
        let snapshot = admission.snapshot(Duration::ZERO).unwrap();
        let content = &snapshot["stats"]["content"];
        assert_eq!(content["unique_retrievals"]["peak"], 2);
        assert_eq!(content["unique_retrievals"]["current"], 0);
        assert_eq!(content["detached_failed"], 2);
        assert_eq!(content["detached_succeeded"], 2);
        assert_eq!(content["current"], 0);
    }

    #[tokio::test]
    async fn completed_wait_or_already_released_permit_is_not_retained() {
        let admission = Admission::new(1);
        let mut permit = admission.acquire(RequestClass::Content).unwrap();
        let handler = permit.watch_handler();
        let mut permit = handler
            .join(tokio::spawn(async move { permit }))
            .await
            .unwrap();
        let handler = permit.watch_handler();
        drop(permit);
        drop(handler);
        let snapshot = admission.snapshot(Duration::ZERO).unwrap();
        let content = &snapshot["stats"]["content"];
        assert_eq!(content["current"], 0);
        assert_eq!(content["retained_started"], 0);
        assert_eq!(content["retained"]["peak"], 0);
    }
}
