use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{StreamExt, stream};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, time::timeout};
use tokio_postgres::error::SqlState;

use crate::{
    BundleItems, CONSENSUS_DEPTH, Gateway, MAX_BUNDLE_DEPTH, NodeInfo,
    database::{
        BlockStore, BundleLocation, Checkpoint, IndexBlock, ObjectMetadata, ResolvedBatchTags,
    },
    decode_b64, endpoint, parse_u128, require_bundle_tags,
};

// The 32-height admission window includes queued results until they are committed.
const TRANSACTION_READY_BATCHES: usize = 32;

#[derive(Debug, Serialize)]
pub struct ImportSummary {
    pub start_height: u64,
    pub end_height: u64,
    pub imported_blocks: u64,
    pub imported_through: Option<u64>,
    pub checkpoint_height: u64,
    pub checkpoint_hash: String,
}

#[derive(Debug, Serialize)]
pub struct MetadataSummary {
    pub start_height: u64,
    pub end_height: u64,
    pub imported_blocks: u64,
    pub imported_transactions: u64,
}

#[derive(Debug, Serialize)]
pub struct BundleSummary {
    pub start_height: u64,
    pub end_height: u64,
    pub imported_roots: u64,
    pub imported_occurrences: u64,
}

#[derive(Debug)]
pub(crate) struct RootFacts {
    pub(crate) block_hash: [u8; 48],
    pub(crate) timestamp: u64,
    pub(crate) transaction_ids: Vec<Vec<u8>>,
    pub(crate) object: ObjectMetadata,
}

impl RootFacts {
    pub(crate) fn heap_bytes(&self) -> usize {
        self.transaction_ids.iter().fold(
            self.object
                .heap_bytes()
                .saturating_add(self.transaction_ids.capacity() * std::mem::size_of::<Vec<u8>>()),
            |bytes, id| bytes.saturating_add(id.capacity()),
        )
    }
}

fn chain_caught_up(through: Option<u64>, pending: Option<u64>, tip: u64) -> bool {
    tip.checked_sub(CONSENSUS_DEPTH).is_some_and(|safe| {
        through.is_some_and(|height| height >= safe) && pending.is_none_or(|height| height > safe)
    })
}

pub(crate) async fn follow_chain_step(
    gateway: &Gateway,
    store: &mut BlockStore,
    on_caught_up: impl FnOnce(bool),
) -> Result<bool> {
    let state = store.state().await?;
    ensure!(
        state.as_ref().is_none_or(|state| state.start_height == 0),
        "automatic full-chain indexing requires coverage starting at genesis"
    );
    let info: NodeInfo = gateway
        .get_json(&gateway.config.trusted_node_url, "info")
        .await?;
    let through = state.as_ref().and_then(|state| state.imported_through);
    let pending = if let Some(through) = through {
        let blocks = store.pending_metadata_blocks(0, through, 1).await?;
        let transactions = store.pending_transactions(0, through, 1, &[]).await?;
        blocks
            .first()
            .map(|block| block.height)
            .into_iter()
            .chain(transactions.first().map(|(_, height)| *height))
            .min()
    } else {
        None
    };
    on_caught_up(chain_caught_up(through, pending, info.height));
    if let Some(height) = pending {
        let through = through.unwrap();
        let mut metadata_store = store.reconnect().await?;
        let end = through.max(height.saturating_add(511)).min(info.height);
        let (anchors, metadata) = tokio::join!(
            import_range(gateway, store, 0, end),
            import_metadata(
                gateway,
                &mut metadata_store,
                height,
                height.saturating_add(255).min(through)
            ),
        );
        anchors.context("importing block anchors")?;
        metadata.context("importing transaction metadata")?;
        return Ok(true);
    }
    let end = through
        .map_or(255, |height| height.saturating_add(256))
        .min(info.height);
    let summary = import_range(gateway, store, 0, end).await?;
    Ok(summary.imported_blocks > 0)
}

pub async fn import_range(
    gateway: &Gateway,
    store: &mut BlockStore,
    start: u64,
    end: u64,
) -> Result<ImportSummary> {
    ensure!(start <= end, "invalid import range");
    let coverage_start = start.saturating_sub(1);
    let source = gateway.config.trusted_node_url.as_str();
    let deadline = gateway.config.request_timeout;
    let (state, tip) = timeout(deadline, async {
        let existing = store.state().await?;
        if let Some(state) = &existing {
            ensure!(
                state.start_height == coverage_start,
                "import start does not match stored range"
            );
            ensure!(
                state.source == source,
                "trusted node source does not match stored import"
            );
        }
        let info: NodeInfo = gateway
            .request_optional_json(gateway.client.get(endpoint(source, "info")))
            .await?
            .context("trusted node info is unavailable")?;
        let stable_height = info
            .height
            .checked_sub(CONSENSUS_DEPTH)
            .context("trusted node has no stable block index")?;
        ensure!(end <= info.height, "import end exceeds trusted node height");
        let tip = read_checkpoint(gateway, info.height).await?;
        let checkpoint = match existing {
            Some(state) => {
                ensure!(
                    state.checkpoint.height <= stable_height,
                    "stored checkpoint is no longer stable at the trusted node"
                );
                verify_checkpoint(gateway, &state.checkpoint).await?;
                if let Some(through) = state
                    .imported_through
                    .filter(|height| *height > state.checkpoint.height)
                {
                    let mut ancestor = through.min(info.height);
                    loop {
                        let remote = read_checkpoint(gateway, ancestor).await?;
                        if store.canonical_hash(ancestor).await?.as_deref()
                            == Some(remote.hash.as_slice())
                        {
                            break;
                        }
                        ensure!(
                            ancestor > state.checkpoint.height,
                            "reorg crosses protected checkpoint"
                        );
                        ancestor -= 1;
                    }
                    verify_checkpoint(gateway, &tip).await?;
                    if ancestor < through {
                        store.rewind(ancestor, &state.checkpoint, source).await?;
                    }
                }
                if stable_height > state.checkpoint.height {
                    let next = read_checkpoint(gateway, stable_height).await?;
                    verify_checkpoint(gateway, &state.checkpoint).await?;
                    verify_checkpoint(gateway, &next).await?;
                    store
                        .advance_checkpoint(&state.checkpoint, &next, source)
                        .await?;
                    next
                } else {
                    state.checkpoint
                }
            }
            None => read_checkpoint(gateway, stable_height).await?,
        };
        let state = store
            .initialize(coverage_start, &checkpoint, source)
            .await?;
        Ok::<_, anyhow::Error>((state, tip))
    })
    .await
    .context("import initialization timed out")??;

    let mut imported_through = state.imported_through;
    let mut imported_blocks = 0;
    let mut next_height = imported_through
        .map(|height| height.checked_add(1).context("import cursor overflow"))
        .transpose()?
        .unwrap_or(coverage_start);
    while next_height <= end {
        // One overlapping entry links a resumed batch, even for genesis-only coverage.
        let fetch_start = imported_through.unwrap_or(next_height);
        let fetch_end = end.min(fetch_start.saturating_add(255));
        let skip = usize::from(imported_through.is_some());
        let committed = timeout(deadline, async {
            verify_checkpoint(gateway, &state.checkpoint).await?;
            let entries = gateway
                .trusted_block_index(fetch_start, fetch_end)
                .await?
                .context("trusted block index batch is unavailable")?;
            ensure!(
                entries.len() as u64 == fetch_end - fetch_start + 1,
                "trusted block index returned an incomplete batch"
            );
            let mut blocks: Vec<IndexBlock> = Vec::with_capacity(entries.len());
            for (index, entry) in entries.into_iter().enumerate() {
                let hash = decode_b64(&entry.hash, "block hash")?;
                ensure!(hash.len() == 48, "invalid block hash length");
                let tx_root = decode_b64(&entry.tx_root, "block tx_root")?;
                ensure!(
                    matches!(tx_root.len(), 0 | 32),
                    "invalid block tx_root length"
                );
                if let Some(previous) = blocks.last() {
                    ensure!(
                        entry.weave_size >= previous.weave_size,
                        "trusted block index weave size decreased"
                    );
                }
                let height = fetch_start + index as u64;
                if height == state.checkpoint.height {
                    ensure!(
                        hash == state.checkpoint.hash,
                        "batch disagrees with the pinned checkpoint"
                    );
                }
                blocks.push(IndexBlock {
                    height,
                    hash,
                    previous_hash: blocks.last().map(|previous| previous.hash.clone()),
                    tx_root,
                    weave_size: entry.weave_size,
                });
            }
            verify_checkpoint(gateway, &state.checkpoint).await?;
            verify_checkpoint(gateway, &tip).await?;
            store
                .commit_batch(&blocks[skip..], &state.checkpoint, source)
                .await?;
            Ok::<_, anyhow::Error>((blocks.len() - skip) as u64)
        })
        .await
        .with_context(|| format!("block index batch {fetch_start}..={fetch_end} timed out"))??;
        imported_blocks += committed;
        imported_through = Some(fetch_end);
        next_height = fetch_end.checked_add(1).context("import cursor overflow")?;
    }

    Ok(ImportSummary {
        start_height: start,
        end_height: end,
        imported_blocks,
        imported_through,
        checkpoint_height: state.checkpoint.height,
        checkpoint_hash: URL_SAFE_NO_PAD.encode(&state.checkpoint.hash),
    })
}

pub async fn import_metadata(
    gateway: &Gateway,
    store: &mut BlockStore,
    start: u64,
    end: u64,
) -> Result<MetadataSummary> {
    ensure!(start <= end, "invalid metadata import range");
    let deadline = gateway.config.request_timeout;
    let state = timeout(deadline, store.state())
        .await
        .context("metadata import initialization timed out")??
        .context("block index is not initialized")?;
    ensure!(
        state.source == gateway.config.trusted_node_url,
        "trusted node source does not match stored import"
    );
    let imported_through = state
        .imported_through
        .context("block index has no imported canonical coverage")?;
    ensure!(
        start >= state.start_height && end <= imported_through,
        "metadata range {start}..={end} is outside imported block-index coverage {}..={imported_through}",
        state.start_height
    );

    let mut transaction_store = store.reconnect().await?;
    let (progress, mut updates) = tokio::sync::watch::channel(());
    let headers = Mutex::new(HashMap::new());
    let blocks = async {
        let mut imported = 0;
        loop {
            let blocks = timeout(deadline, store.pending_metadata_blocks(start, end, 256))
                .await
                .context("pending block metadata query timed out")??;
            if blocks.is_empty() {
                break;
            }
            let (sender, mut ready) = mpsc::channel(1);
            let produce = queue_metadata(block_metadata(gateway, blocks, &headers), sender);
            let consume = async {
                while let Some(batch) = ready.recv().await {
                    for header in batch {
                        let (block, timestamp, transaction_ids) = header?;
                        timeout(
                            deadline,
                            store.record_block_metadata(&block, timestamp, &transaction_ids),
                        )
                        .await
                        .with_context(|| {
                            format!("block metadata at height {} timed out", block.height)
                        })??;
                        imported += 1;
                        progress.send_replace(());
                    }
                }
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(produce, consume)?;
        }
        drop(progress);
        Ok::<_, anyhow::Error>(imported)
    };
    let transactions = async {
        let mut imported = 0;
        loop {
            updates.borrow_and_update();
            // Keep the rolling pipeline future off the Windows caller's stack.
            imported += Box::pin(import_pending_transactions(
                gateway,
                &mut transaction_store,
                start,
                end,
                &headers,
            ))
            .await?;
            if updates.changed().await.is_err() {
                break;
            }
        }
        Ok::<_, anyhow::Error>(imported)
    };
    let (imported_blocks, imported_transactions) = tokio::try_join!(blocks, transactions)?;

    Ok(MetadataSummary {
        start_height: start,
        end_height: end,
        imported_blocks,
        imported_transactions,
    })
}

type TransactionJob = (u64, Vec<Vec<u8>>);

type VerifiedTransactionJob = (
    u64,
    Vec<Vec<u8>>,
    HashMap<Vec<u8>, ObjectMetadata>,
    Option<crate::profiling::Timer>,
);

fn pending_transaction_jobs<'a, F>(
    query: &'a (impl Fn(Vec<u64>) -> F + Sync),
    active: &'a parking_lot::Mutex<std::collections::BTreeSet<u64>>,
    committed: &'a tokio::sync::Notify,
) -> impl futures_util::Stream<Item = Result<TransactionJob>> + Send + 'a
where
    F: Future<Output = Result<Vec<(Vec<u8>, u64)>>> + Send + 'a,
{
    stream::try_unfold(
        std::collections::VecDeque::<TransactionJob>::new(),
        move |mut queued| async move {
            loop {
                if active.lock().len() == 32 {
                    committed.notified().await;
                    continue;
                }
                if let Some(job) = queued.pop_front() {
                    active.lock().insert(job.0);
                    return Ok(Some((job, queued)));
                }
                let excluded: Vec<u64> = active.lock().iter().copied().collect();
                let pending = crate::profiling::measure(
                    crate::profiling::Stage::TransactionPending,
                    query(excluded.clone()),
                )
                .await?;
                if pending.is_empty() {
                    // A commit during the query may have made an excluded block eligible again.
                    if !active.lock().iter().copied().eq(excluded.iter().copied()) {
                        continue;
                    }
                    if excluded.is_empty() {
                        return Ok(None);
                    }
                    committed.notified().await;
                    continue;
                }
                let mut groups = std::collections::BTreeMap::<_, Vec<_>>::new();
                for (id, height) in pending {
                    groups.entry(height).or_default().push(id);
                }
                queued.extend(groups);
            }
        },
    )
}

async fn import_pending_transactions(
    gateway: &Gateway,
    store: &mut BlockStore,
    start: u64,
    end: u64,
    headers: &Mutex<HashMap<Vec<u8>, crate::BlockHeader>>,
) -> Result<u64> {
    use std::collections::BTreeSet;
    let deadline = gateway.config.request_timeout;
    let query_store = store.reconnect().await?;
    let active = parking_lot::Mutex::new(BTreeSet::new());
    let committed = tokio::sync::Notify::new();
    let authenticated = parking_lot::Mutex::new((None, HashMap::<Vec<u8>, ObjectMetadata>::new()));
    let slots = tokio::sync::Semaphore::new(64);
    let profile = crate::profiling::Profile::transaction_window(format!("{start}..{end}"));
    profile.phase(2);
    let query = |excluded: Vec<u64>| {
        let query_store = &query_store;
        async move {
            timeout(
                deadline,
                query_store.pending_transactions(start, end, 256, &excluded),
            )
            .await
            .context("pending transaction metadata query timed out")?
        }
    };
    let jobs = pending_transaction_jobs(&query, &active, &committed);
    let fetched = jobs
        .map(|job| async {
            let (height, ids) = job?;
            let result = async {
                let anchor =
                    crate::profiling::measure(crate::profiling::Stage::TransactionAnchor, async {
                        timeout(deadline, query_store.block_pair(height))
                            .await
                            .context("transaction block anchor query timed out")?
                    })
                    .await?;
                let anchor = anchor.map(|(previous, block)| {
                    let header = headers.lock().unwrap().remove(&block.hash);
                    (previous, block, header)
                });
                let cached = {
                    let mut cached = authenticated.lock();
                    if cached.0 == Some(height) {
                        std::mem::take(&mut cached.1)
                    } else {
                        HashMap::new()
                    }
                };
                timeout(
                    deadline,
                    transaction_metadata(gateway, height, ids, anchor, cached, &slots),
                )
                .await
                .with_context(|| format!("transaction metadata at height {height} timed out"))?
            }
            .await;
            match result {
                Ok((height, ids, verified)) => Ok((
                    height,
                    ids,
                    verified,
                    crate::profiling::start(crate::profiling::Stage::TransactionQueueWait),
                )),
                Err(error) => Err(error),
            }
        })
        .buffer_unordered(32)
        .boxed();
    let (sender, mut ready) = mpsc::channel(TRANSACTION_READY_BATCHES);
    let produce = queue_metadata(fetched, sender);
    let consume = persist_transaction_metadata(
        store,
        &mut ready,
        &active,
        &committed,
        &authenticated,
        deadline,
        256,
    );
    let work = crate::profiling::scope(Some(Arc::clone(&profile)), async {
        let (_, imported) = tokio::try_join!(produce, consume)?;
        Ok::<_, anyhow::Error>(imported)
    });
    tokio::pin!(work);
    let mut samples = tokio::time::interval(Duration::from_secs(5));
    samples.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let result = loop {
        tokio::select! {
            result = &mut work => break result,
            _ = samples.tick() => {
                let mut sample = profile.snapshot("sample");
                sample["fetch_slots_held"] = (64 - slots.available_permits()).into();
                eprintln!("transaction_profile {sample}");
            }
        }
    };
    profile.finish(if result.is_ok() {
        "completed"
    } else {
        "failed"
    });
    result
}

async fn persist_transaction_metadata(
    store: &mut BlockStore,
    ready: &mut mpsc::Receiver<Vec<Result<VerifiedTransactionJob>>>,
    active: &parking_lot::Mutex<std::collections::BTreeSet<u64>>,
    committed: &tokio::sync::Notify,
    authenticated: &parking_lot::Mutex<(Option<u64>, HashMap<Vec<u8>, ObjectMetadata>)>,
    deadline: Duration,
    batch_size: usize,
) -> Result<u64> {
    ensure!(
        (1..=256).contains(&batch_size),
        "invalid metadata batch size"
    );
    let mut imported = 0;
    let mut objects = Vec::with_capacity(batch_size);
    let mut completed = Vec::with_capacity(32);
    while let Some(batch) = ready.recv().await {
        for result in batch {
            let (height, ids, mut verified, queued) = result?;
            if let Some(queued) = queued {
                queued.finish(true, 0);
            }
            for id in ids {
                objects.push(
                    verified
                        .remove(&id)
                        .context("verified transaction is missing")?,
                );
                if objects.len() == batch_size {
                    crate::profiling::measure(crate::profiling::Stage::Persistence, async {
                        timeout(deadline, store.record_objects(&objects))
                            .await
                            .context("transaction persistence timed out")?
                    })
                    .await?;
                    imported += objects.len() as u64;
                    objects.clear();
                    for height in completed.drain(..) {
                        active.lock().remove(&height);
                    }
                    committed.notify_one();
                }
            }
            if !verified.is_empty() {
                // Retain at most one legacy full-block reconstruction between selections.
                *authenticated.lock() = (Some(height), verified);
            }
            if objects.is_empty() {
                active.lock().remove(&height);
                committed.notify_one();
            } else {
                completed.push(height);
            }
        }
        // Flush a partial ready batch without waiting for more network work.
        if !objects.is_empty() {
            crate::profiling::measure(crate::profiling::Stage::Persistence, async {
                timeout(deadline, store.record_objects(&objects))
                    .await
                    .context("transaction persistence timed out")?
            })
            .await?;
            imported += objects.len() as u64;
            objects.clear();
        }
        for height in completed.drain(..) {
            active.lock().remove(&height);
        }
        committed.notify_one();
    }
    Ok(imported)
}

async fn queue_metadata<T>(
    entries: impl futures_util::Stream<Item = Result<T>>,
    sender: mpsc::Sender<Vec<Result<T>>>,
) -> Result<()> {
    let batches = entries.ready_chunks(32);
    tokio::pin!(batches);
    while let Some(batch) = batches.next().await {
        let failed = batch.iter().any(Result::is_err);
        let sent =
            crate::profiling::measure(crate::profiling::Stage::TransactionQueueSend, async {
                sender
                    .send(batch)
                    .await
                    .map_err(|_| anyhow::anyhow!("metadata writer stopped"))
            })
            .await;
        if sent.is_err() || failed {
            break;
        }
    }
    Ok(())
}

async fn transaction_metadata(
    gateway: &Gateway,
    height: u64,
    ids: Vec<Vec<u8>>,
    anchor: Option<(IndexBlock, IndexBlock, Option<crate::BlockHeader>)>,
    mut cached: HashMap<Vec<u8>, ObjectMetadata>,
    slots: &tokio::sync::Semaphore,
) -> Result<(u64, Vec<Vec<u8>>, HashMap<Vec<u8>, ObjectMetadata>)> {
    if ids.iter().all(|id| cached.contains_key(id)) {
        return Ok((height, ids, cached));
    }
    let remaining = std::sync::atomic::AtomicUsize::new(crate::MAX_BLOCK_TRANSACTION_BYTES);
    let fetch = |id: String| {
        let remaining = &remaining;
        async move {
            let _permit =
                crate::profiling::measure(crate::profiling::Stage::TransactionAdmission, async {
                    slots
                        .acquire()
                        .await
                        .context("metadata fetch admission closed")
                })
                .await?;
            let (_, verified) = gateway.fetch_transaction(&id, height, remaining).await?;
            Ok::<_, anyhow::Error>(verified.metadata)
        }
    };
    let first = fetch(URL_SAFE_NO_PAD.encode(&ids[0])).await?;
    let mut objects = vec![first];
    if objects[0].format != Some(1) || objects[0].denomination != Some(0) {
        let fetched = stream::iter(
            ids.iter()
                .skip(1)
                .map(|id: &Vec<u8>| URL_SAFE_NO_PAD.encode(id)),
        )
        .boxed()
        .map(fetch)
        .buffer_unordered(32);
        tokio::pin!(fetched);
        while let Some(object) = fetched.next().await {
            objects.push(object?);
        }
    }
    if objects
        .iter()
        .any(|object| object.format == Some(1) && object.denomination == Some(0))
    {
        let header = crate::profiling::measure(crate::profiling::Stage::TransactionAnchor, async {
            let header = if let Some((previous, block, header)) = anchor {
                transaction_block(gateway, &previous, &block, header).await?
            } else {
                let entries = gateway
                    .trusted_block_index(height.saturating_sub(1), height)
                    .await?
                    .context("trusted transaction block index is unavailable")?;
                let block = entries
                    .last()
                    .context("missing trusted transaction block")?;
                let entry = crate::BlockIndexEntry {
                    hash: block.hash.clone(),
                    tx_root: block.tx_root.clone(),
                    weave_size: block.weave_size.to_string(),
                };
                let encoded_id = URL_SAFE_NO_PAD.encode(&ids[0]);
                let header = gateway
                    .authenticate_block(&entry, height, Some(&encoded_id))
                    .await?;
                let previous_size = if height == 0 {
                    0
                } else {
                    entries[0].weave_size
                };
                ensure!(
                    block.weave_size.checked_sub(previous_size)
                        == Some(parse_u128(&header.block_size, "block size")?),
                    "block size does not match trusted weave geometry"
                );
                if height > 0 {
                    ensure!(
                        header.previous_block == entries[0].hash,
                        "block predecessor does not match trusted index"
                    );
                }
                header
            };
            Ok(header)
        })
        .await?;
        let fetched_bytes = crate::MAX_BLOCK_TRANSACTION_BYTES
            - remaining.load(std::sync::atomic::Ordering::Relaxed);
        let (_, verified) = gateway
            .verify_block_transactions(header, objects, fetched_bytes, Some((slots, &remaining)))
            .await?;
        cached = verified
            .into_iter()
            .map(|object| (object.id.clone(), object))
            .collect();
    } else {
        cached = objects
            .into_iter()
            .map(|object| (object.id.clone(), object))
            .collect();
    }
    Ok((height, ids, cached))
}

async fn transaction_block(
    gateway: &Gateway,
    previous: &IndexBlock,
    block: &IndexBlock,
    header: Option<crate::BlockHeader>,
) -> Result<crate::BlockHeader> {
    let header = match header {
        Some(header) => header,
        None => gateway.verified_block(block).await?,
    };
    ensure!(
        block.weave_size.checked_sub(previous.weave_size)
            == Some(parse_u128(&header.block_size, "block size")?),
        "block size does not match trusted weave geometry"
    );
    Ok(header)
}

fn retain_transaction_header(
    headers: &Mutex<HashMap<Vec<u8>, crate::BlockHeader>>,
    hash: &[u8],
    header: crate::BlockHeader,
) {
    // Keep only fields used by transaction-root verification.
    let header = crate::BlockHeader {
        indep_hash: header.indep_hash,
        height: header.height,
        txs: header.txs,
        tx_root: header.tx_root,
        block_size: header.block_size,
        weave_size: header.weave_size,
        ..crate::BlockHeader::default()
    };
    let bytes = std::mem::size_of_val(&header)
        + hash.len()
        + header.txs.capacity() * std::mem::size_of::<String>()
        + header.txs.iter().map(String::capacity).sum::<usize>()
        + header.indep_hash.capacity()
        + header.tx_root.capacity()
        + header.block_size.capacity()
        + header.weave_size.capacity();
    if bytes <= 128 * 1024 {
        let mut headers = headers.lock().unwrap();
        if headers.len() < 256 {
            headers.insert(hash.to_vec(), header);
        }
    }
}

fn block_metadata<'a>(
    gateway: &'a Gateway,
    blocks: Vec<IndexBlock>,
    headers: &'a Mutex<HashMap<Vec<u8>, crate::BlockHeader>>,
) -> impl futures_util::Stream<Item = Result<(IndexBlock, u64, Vec<Vec<u8>>)>> + Send + 'a {
    stream::iter(blocks)
        .map(move |block| async move {
            let metadata = timeout(gateway.config.request_timeout, async {
                let header = gateway.verified_block(&block).await?;
                let transaction_ids = header
                    .txs
                    .iter()
                    .map(|id| {
                        let id = decode_b64(id, "block transaction ID")?;
                        ensure!(id.len() == 32, "invalid block transaction ID length");
                        Ok(id)
                    })
                    .collect::<Result<Vec<_>>>()?;
                let timestamp = header.timestamp;
                retain_transaction_header(headers, &block.hash, header);
                Ok::<_, anyhow::Error>((timestamp, transaction_ids))
            })
            .await
            .with_context(|| format!("block metadata at height {} timed out", block.height))?
            .with_context(|| format!("importing block metadata at height {}", block.height))?;
            Ok((block, metadata.0, metadata.1))
        })
        .buffer_unordered(32)
}

#[cfg(test)]
mod metadata_tests {
    #[test]
    fn bundle_readiness_requires_metadata_through_the_current_safe_height() {
        let tip = super::CONSENSUS_DEPTH + 100;
        assert!(!super::chain_caught_up(None, None, tip));
        assert!(!super::chain_caught_up(Some(99), None, tip));
        assert!(!super::chain_caught_up(Some(150), Some(100), tip));
        assert!(super::chain_caught_up(Some(100), Some(101), tip));
        assert!(super::chain_caught_up(Some(100), None, tip));
        assert!(!super::chain_caught_up(Some(100), None, tip + 1));
        assert!(!super::chain_caught_up(
            Some(100),
            None,
            super::CONSENSUS_DEPTH - 1
        ));
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; verifies cross-block batch rollback"]
    async fn failed_metadata_batch_keeps_heights_pending() -> Result<()> {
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
        let fixture: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../tests/fixtures/mainnet-genesis-transactions.json"
        ))?;
        let tx = crate::transactions::decode_transaction(fixture.into_iter().next().unwrap())?;
        let object = crate::transactions::verify_transaction(&tx, &tx.id, 0)?.metadata;
        let id = object.id.clone();
        let before: i64 = client
            .query_one("SELECT count(*) FROM public.objects WHERE id=$1", &[&id])
            .await?
            .get(0);
        let mut conflicting = object.clone();
        conflicting.signature.push(0);
        let (sender, mut ready) = mpsc::channel(1);
        sender
            .send(vec![
                Ok((
                    10,
                    vec![id.clone()],
                    HashMap::from([(id.clone(), object)]),
                    None,
                )),
                Ok((
                    11,
                    vec![id.clone()],
                    HashMap::from([(id.clone(), conflicting)]),
                    None,
                )),
            ])
            .await
            .map_err(|_| anyhow::anyhow!("metadata queue closed"))?;
        drop(sender);
        let pending = std::collections::BTreeSet::from([10, 11]);
        let active = parking_lot::Mutex::new(pending.clone());
        let committed = tokio::sync::Notify::new();
        let authenticated = parking_lot::Mutex::new((None, HashMap::new()));
        let mut store = BlockStore::connect(&url).await?;
        let error = persist_transaction_metadata(
            &mut store,
            &mut ready,
            &active,
            &committed,
            &authenticated,
            Duration::from_secs(5),
            256,
        )
        .await
        .unwrap_err();
        ensure!(
            error.to_string().contains("conflicting immutable object"),
            "{error:#}"
        );
        assert_eq!(*active.lock(), pending);
        let after: i64 = client
            .query_one("SELECT count(*) FROM public.objects WHERE id=$1", &[&id])
            .await?
            .get(0);
        assert_eq!(before, after);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn transaction_fetches_finish_while_writer_is_blocked() -> Result<()> {
        use std::collections::BTreeSet;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let pending = parking_lot::Mutex::new(
            (0u64..33)
                .map(|height| (height.to_le_bytes().to_vec(), height))
                .collect::<Vec<_>>(),
        );
        let active = parking_lot::Mutex::new(BTreeSet::new());
        let committed = tokio::sync::Notify::new();
        let releases = (0..32)
            .map(|_| tokio::sync::Notify::new())
            .collect::<Vec<_>>();
        let finished = tokio::sync::Notify::new();
        let started = AtomicUsize::new(0);
        let query = |excluded: Vec<u64>| {
            let pending = &pending;
            async move {
                Ok(pending
                    .lock()
                    .iter()
                    .filter(|(_, height)| !excluded.contains(height))
                    .cloned()
                    .collect())
            }
        };
        let jobs = pending_transaction_jobs(&query, &active, &committed)
            .map(|job| {
                let releases = &releases;
                let finished = &finished;
                let started = &started;
                async move {
                    let job = job?;
                    started.fetch_add(1, Ordering::Relaxed);
                    if job.0 < 32 {
                        releases[job.0 as usize].notified().await;
                        finished.notify_one();
                    }
                    Ok(job)
                }
            })
            .buffer_unordered(32);
        let (sender, mut ready) = mpsc::channel(TRANSACTION_READY_BATCHES);
        let produce = queue_metadata(jobs, sender);
        let consume = async {
            // Hold every commit while admitted fetches complete one at a time.
            for release in &releases {
                release.notify_one();
                timeout(Duration::from_secs(1), finished.notified())
                    .await
                    .context("full writer queue stopped an admitted fetch")?;
            }
            assert_eq!(
                started.load(Ordering::Relaxed),
                32,
                "admitted more work before a commit"
            );
            let mut persisted = BTreeSet::new();
            while let Some(batch) = ready.recv().await {
                for job in batch {
                    let (height, _) = job?;
                    assert!(persisted.insert(height), "persisted a height twice");
                    pending.lock().retain(|(_, candidate)| *candidate != height);
                    active.lock().remove(&height);
                    committed.notify_one();
                }
            }
            assert_eq!(persisted, (0u64..33).collect());
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(produce, consume)?;
        Ok(())
    }

    #[tokio::test]
    async fn transaction_selection_refills_past_a_stalled_window() -> Result<()> {
        use std::collections::BTreeSet;
        let pending = parking_lot::Mutex::new(
            (0u64..334)
                .map(|id| {
                    let height = if id == 0 {
                        0
                    } else if id <= 300 {
                        1
                    } else {
                        id - 299
                    };
                    (id.to_le_bytes().to_vec(), height)
                })
                .collect::<Vec<_>>(),
        );
        let active = parking_lot::Mutex::new(BTreeSet::new());
        let committed = tokio::sync::Notify::new();
        let release = tokio::sync::Notify::new();
        let selected_ids = std::sync::atomic::AtomicUsize::new(0);
        let query = |excluded: Vec<u64>| {
            let pending = &pending;
            let selected_ids = &selected_ids;
            async move {
                assert!(excluded.len() < 32);
                let selected = pending
                    .lock()
                    .iter()
                    .filter(|(_, height)| !excluded.contains(height))
                    .take(256)
                    .cloned()
                    .collect::<Vec<_>>();
                selected_ids.fetch_add(selected.len(), std::sync::atomic::Ordering::Relaxed);
                tokio::task::yield_now().await;
                Ok(selected)
            }
        };
        let jobs = pending_transaction_jobs(&query, &active, &committed)
            .map(|job| async {
                let job = job?;
                if job.0 == 0 {
                    release.notified().await;
                }
                Ok(job)
            })
            .buffer_unordered(32);
        let (sender, mut ready) = mpsc::channel(1);
        let produce = queue_metadata(jobs, sender);
        let consume = async {
            let mut seen = BTreeSet::new();
            while let Some(batch) = ready.recv().await {
                for result in batch {
                    let (height, ids) = result?;
                    assert!(active.lock().len() <= 32);
                    for id in &ids {
                        assert!(seen.insert(id.clone()), "transaction selected twice");
                    }
                    pending.lock().retain(|(id, _)| !ids.contains(id));
                    active.lock().remove(&height);
                    committed.notify_one();
                    if height == 34 {
                        assert!(!seen.contains(&0u64.to_le_bytes().to_vec()));
                        release.notify_one();
                    }
                }
            }
            assert_eq!(seen.len(), 334);
            assert!(pending.lock().is_empty());
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(3), async {
            tokio::try_join!(produce, consume)
        })
        .await
        .context("selection waited for the stalled first window")??;
        assert_eq!(selected_ids.load(std::sync::atomic::Ordering::Relaxed), 334);
        Ok(())
    }

    #[tokio::test]
    async fn metadata_queue_profiles_backpressure_and_stops_polling_upstream() -> Result<()> {
        let profile = crate::profiling::Profile::transaction_window("queue-test".to_owned());
        let pulled = std::sync::atomic::AtomicUsize::new(0);
        let entries = stream::iter((0..65).map(Ok)).inspect(|_| {
            pulled.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        let (sender, mut ready) = mpsc::channel(1);
        let produce =
            crate::profiling::scope(Some(Arc::clone(&profile)), queue_metadata(entries, sender));
        tokio::pin!(produce);
        let blocked = async {
            loop {
                let sample = profile.snapshot("sample");
                if sample["stages"]["transaction_queue_send"]["started"] == 2 {
                    assert_eq!(sample["stages"]["transaction_queue_send"]["active"], 1);
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            result = &mut produce => panic!("producer bypassed the full queue: {result:?}"),
            result = timeout(Duration::from_secs(1), blocked) => result?,
        }
        assert_eq!(pulled.load(std::sync::atomic::Ordering::Relaxed), 64);
        let consume = async {
            let mut received = Vec::new();
            while let Some(batch) = ready.recv().await {
                for entry in batch {
                    received.push(entry?);
                }
            }
            assert_eq!(received, (0..65).collect::<Vec<_>>());
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(1), async {
            tokio::try_join!(produce, consume)
        })
        .await??;
        let sample = profile.snapshot("sample");
        assert_eq!(sample["stages"]["transaction_queue_send"]["active"], 0);
        assert_eq!(sample["stages"]["transaction_queue_send"]["completed"], 3);
        profile.finish("completed");
        Ok(())
    }

    #[tokio::test]
    async fn metadata_queue_flushes_partial_batch_and_terminates() {
        let (sender, mut ready) = mpsc::channel(1);
        let produce = queue_metadata(stream::iter((0..65).map(Ok)), sender);
        let consume = async {
            let mut received = Vec::new();
            let mut sizes = Vec::new();
            while let Some(batch) = ready.recv().await {
                sizes.push(batch.len());
                for entry in batch {
                    received.push(entry?);
                }
            }
            assert_eq!(sizes, [32, 32, 1]);
            assert_eq!(received, (0..65).collect::<Vec<_>>());
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(1), async {
            tokio::try_join!(produce, consume)
        })
        .await
        .expect("completed producer left its consumer waiting")
        .unwrap();
    }

    #[tokio::test]
    async fn metadata_queue_flushes_ready_items_before_stalled_tail() {
        let (sender, mut ready) = mpsc::channel(1);
        let entries = stream::iter([Ok(7)]).chain(stream::pending());
        let produce = queue_metadata(entries, sender);
        tokio::pin!(produce);
        timeout(Duration::from_secs(1), async {
            tokio::select! {
                result = &mut produce => panic!("infinite producer finished: {result:?}"),
                batch = ready.recv() => {
                    let batch = batch.unwrap();
                    assert_eq!(batch.len(), 1);
                    assert_eq!(*batch[0].as_ref().unwrap(), 7);
                }
            }
        })
        .await
        .expect("ready metadata was held behind a stalled tail");
    }

    #[tokio::test]
    async fn legacy_block_reuses_fetched_headers_and_rejects_corruption() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let fixture: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../tests/fixtures/mainnet-genesis-transactions.json"
        ))
        .unwrap();
        let seeds: Vec<_> = fixture
            .iter()
            .take(32)
            .map(|value| {
                let tx = crate::transactions::decode_transaction(value.clone()).unwrap();
                crate::transactions::verify_transaction(&tx, &tx.id, 0)
                    .unwrap()
                    .metadata
            })
            .collect();
        let header = crate::BlockHeader {
            height: 0,
            indep_hash: "7wIU7KolICAjClMlcZ38LZzshhI7xGkm2tDCJR7Wvhe3ESUo2-Z4-y0x1uaglRJE"
                .to_owned(),
            txs: fixture
                .iter()
                .map(|value| value["id"].as_str().unwrap().to_owned())
                .collect(),
            block_size: "0".to_owned(),
            weave_size: "0".to_owned(),
            tx_root: "P_OiqMNN1s4ltcaq0HXb9VFos_Zz6LFjM8ogUG0vJek".to_owned(),
            ..crate::BlockHeader::default()
        };
        let responses: HashMap<_, _> = fixture
            .into_iter()
            .enumerate()
            .map(|(i, value)| (value["id"].as_str().unwrap().to_owned(), (i, value)))
            .collect();
        let responses = Arc::new(responses);
        let gate = Arc::new(Notify::new());
        let count = Arc::new(AtomicUsize::new(0));
        let corrupt = Arc::new(AtomicBool::new(false));
        let (requested, mut requests) = mpsc::unbounded_channel();
        let app = Router::new().route(
            "/tx/{id}",
            get({
                let gate = gate.clone();
                let count = count.clone();
                let corrupt = corrupt.clone();
                move |Path(id): Path<String>| {
                    let (index, mut value) = responses[&id].clone();
                    let gate = gate.clone();
                    let requested = requested.clone();
                    let corrupt = corrupt.load(Ordering::Relaxed);
                    count.fetch_add(1, Ordering::Relaxed);
                    async move {
                        requested.send(index).unwrap();
                        if index == 32 && !corrupt {
                            gate.notified().await;
                        }
                        if index == 64 && corrupt {
                            value["id"] = URL_SAFE_NO_PAD.encode([0u8; 32]).into();
                        }
                        ([("content-type", "application/json")], value.to_string())
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let gateway = Gateway::new(
            crate::Config::new(
                &url,
                &url,
                vec![url.clone()],
                Duration::from_secs(5),
                1,
                1024 * 1024,
            )
            .unwrap(),
        )
        .unwrap();
        let slots = tokio::sync::Semaphore::new(4);
        let remaining = AtomicUsize::new(crate::MAX_BLOCK_TRANSACTION_BYTES);
        let profile = crate::profiling::Profile::transaction_window("genesis".to_owned());
        crate::profiling::scope(Some(Arc::clone(&profile)), async {
        timeout(Duration::from_secs(10), async {
            let fetch = gateway.verify_block_transactions(header, seeds.clone(), 0, Some((&slots, &remaining)));
            tokio::pin!(fetch);
            for _ in 0..8 {
                tokio::select! {
                    _ = &mut fetch => panic!("finished before stalled header was released"),
                    index = requests.recv() => assert!(index.unwrap() >= 32, "seed was fetched twice"),
                }
            }
            gate.notify_one();
            let (header, objects) = fetch.await.unwrap();
            let sample = profile.snapshot("sample");
            assert!(sample["stages"]["transaction_fetch"]["peak_active"].as_u64().unwrap() >= 2);
            assert!(sample["stages"]["cpu_execution"]["completed"].as_u64().unwrap() > 0);
            assert_eq!(count.load(Ordering::Relaxed), header.txs.len() - seeds.len());
            let cached: HashMap<_, _> = objects.into_iter().map(|o| (o.id.clone(), o)).collect();
            let ids = vec![seeds[0].id.clone(), seeds[1].id.clone()];
            let before = count.load(Ordering::Relaxed);
            let (_, returned, cached) = transaction_metadata(&gateway, 0, ids.clone(), None, cached, &slots).await.unwrap();
            assert_eq!(returned, ids);
            assert!(returned.iter().all(|id| cached.contains_key(id)));
            assert_eq!(count.load(Ordering::Relaxed), before);
            corrupt.store(true, Ordering::Relaxed);
            assert!(gateway.verify_block_transactions(header, seeds.clone(), 0, Some((&slots, &remaining))).await.is_err());
        }).await.unwrap();
        }).await;
        profile.finish("completed");
        server.abort();
    }

    use super::*;
    use axum::{Router, extract::Path, routing::get};
    use std::sync::Arc;
    use tokio::{net::TcpListener, sync::Notify};

    #[tokio::test]
    async fn headers_refill_while_earlier_header_is_stalled() {
        let mut blocks = Vec::new();
        let mut responses = HashMap::new();
        for index in 0..64 {
            let mut value = serde_json::json!({
                "indep_hash": "", "height": 1_000_000 + index,
                "previous_block": "", "timestamp": index + 1,
                "nonce": "AQ", "last_retarget": 1, "diff": "1",
                "cumulative_diff": "1", "reward_pool": "0", "wallet_list": "",
                "hash_list_merkle": "", "hash": "", "block_size": "0",
                "weave_size": "0", "tx_root": "", "reward_addr": "unclaimed",
                "tags": [], "txs": [], "packing_2_5_threshold": "0",
                "strict_data_split_threshold": "0", "usd_to_ar_rate": ["1", "1"],
                "scheduled_usd_to_ar_rate": ["1", "1"],
                "poa": {"option": "1", "tx_path": "", "data_path": "", "chunk": ""}
            });
            let header = serde_json::from_value(value.clone()).unwrap();
            let hash = crate::block_indep_hash(&header).unwrap();
            let id = URL_SAFE_NO_PAD.encode(hash);
            value["indep_hash"] = id.clone().into();
            if index == 63 {
                value["timestamp"] = 999.into();
            }
            blocks.push(IndexBlock {
                height: 1_000_000 + index,
                hash: hash.to_vec(),
                previous_hash: None,
                tx_root: Vec::new(),
                weave_size: 0,
            });
            responses.insert(id, (index, value));
        }
        let responses = Arc::new(responses);
        let gate = Arc::new(Notify::new());
        let (requested, mut requests) = mpsc::unbounded_channel();
        let app = Router::new().route(
            "/block/hash/{id}",
            get({
                let gate = gate.clone();
                move |Path(id): Path<String>| {
                    let (index, value) = responses[&id].clone();
                    let gate = gate.clone();
                    let requested = requested.clone();
                    async move {
                        requested.send(index).unwrap();
                        if index == 0 {
                            gate.notified().await;
                        }
                        ([("content-type", "application/json")], value.to_string())
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config = crate::Config::new(
            &url,
            &url,
            vec![url.clone()],
            Duration::from_secs(5),
            1,
            1024,
        )
        .unwrap();
        let gateway = Gateway::new(config).unwrap();
        let first_block = blocks[0].clone();
        let handoff = Mutex::new(HashMap::new());
        let headers = block_metadata(&gateway, blocks, &handoff);
        tokio::pin!(headers);
        timeout(Duration::from_secs(5), async {
            let mut heights = Vec::new();
            let mut rejected = false;
            loop {
                tokio::select! {
                    result = headers.next() => match result.unwrap() {
                        Ok((block, _, _)) => {
                            assert_ne!(block.height, 1_000_000);
                            heights.push(block.height);
                        }
                        Err(error) => {
                            assert!(format!("{error:#}").contains("block indep_hash verification failed"));
                            rejected = true;
                        }
                    },
                    index = requests.recv() => if index.unwrap() >= 32 { break; },
                }
            }
            gate.notify_one();
            while let Some(result) = headers.next().await {
                match result {
                    Ok((block, _, _)) => heights.push(block.height),
                    Err(error) => {
                        assert!(format!("{error:#}").contains("block indep_hash verification failed"));
                        rejected = true;
                    }
                }
            }
            heights.sort_unstable();
            assert_eq!(heights, (1_000_000..1_000_063).collect::<Vec<_>>());
            assert!(rejected);
            let cached = handoff.lock().unwrap().remove(&first_block.hash).unwrap();
            let mut previous = first_block.clone();
            previous.height -= 1;
            let header = transaction_block(&gateway, &previous, &first_block, Some(cached)).await.unwrap();
            assert_eq!(header.indep_hash, URL_SAFE_NO_PAD.encode(&first_block.hash));
            previous.weave_size = 1;
            assert!(transaction_block(&gateway, &previous, &first_block, Some(header)).await.is_err());
        })
        .await
        .unwrap();
        server.abort();
    }
}

pub async fn import_bundles(
    gateway: Gateway,
    store: BlockStore,
    start: u64,
    end: u64,
) -> Result<BundleSummary> {
    ensure!(start <= end, "invalid bundle import range");
    let deadline = gateway.config.request_timeout;
    timeout(deadline, async {
        let state = store
            .state()
            .await?
            .context("block index is not initialized")?;
        ensure!(
            state.source == gateway.config.trusted_node_url,
            "trusted node source does not match stored import"
        );
        let imported_through = state
            .imported_through
            .context("block index has no imported canonical coverage")?;
        ensure!(
            start >= state.start_height && end <= imported_through,
            "bundle range is outside imported block-index coverage"
        );
        ensure!(
            store
                .pending_metadata_blocks(start, end, 1)
                .await?
                .is_empty()
                && store
                    .pending_transactions(start, end, 1, &[])
                    .await?
                    .is_empty(),
            "bundle range has incomplete transaction metadata; import transactions first"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("bundle import initialization timed out")??;

    let mut summary = BundleSummary {
        start_height: start,
        end_height: end,
        imported_roots: 0,
        imported_occurrences: 0,
    };
    (summary.imported_roots, summary.imported_occurrences) =
        crate::background::import(gateway, store, start, end).await?;
    Ok(summary)
}

pub(crate) async fn index_bundle_content(
    gateway: &Gateway,
    store: &mut BlockStore,
    pre_intern: Option<TagPreInterner<'_>>,
    bundle: std::sync::Arc<crate::VerifiedRoot>,
) -> Result<u64> {
    let crate::VerifiedRoot {
        data: root,
        tags,
        facts,
    } = bundle.as_ref();
    index_bundle_source(
        gateway,
        store,
        pre_intern,
        &root.id,
        root.bytes.clone(),
        root.block_height,
        root.cache_hit,
        tags,
        facts.as_ref(),
    )
    .await
}

pub(crate) async fn index_authenticated_bundle(
    gateway: &Gateway,
    store: &mut BlockStore,
    pre_intern: Option<TagPreInterner<'_>>,
    root: &crate::AuthenticatedRoot,
) -> Result<u64> {
    index_bundle_source(
        gateway,
        store,
        pre_intern,
        &root.id,
        root.bytes.with_gateway(gateway).await,
        root.block_height,
        false,
        &root.tags,
        root.facts.as_ref(),
    )
    .await
}

async fn index_bundle_source(
    gateway: &Gateway,
    store: &mut BlockStore,
    pre_intern: Option<TagPreInterner<'_>>,
    encoded_id: &str,
    content: crate::content::Content,
    block_height: u64,
    cache_hit: bool,
    tags: &[crate::Tag],
    facts: Option<&RootFacts>,
) -> Result<u64> {
    let reused_facts = facts.is_some();
    crate::retrieval_deadline(gateway.config.retrieval_timeout, async {
        let root_id = crate::decode_fixed::<32>(encoded_id, "bundle root ID")?;
        let format = require_bundle_tags(tags)?;
        let deadline = gateway.config.request_timeout;
        let status = timeout(deadline, async {
            let state = store
                .state()
                .await?
                .context("block index is not initialized")?;
            ensure!(
                state.source == gateway.config.trusted_node_url,
                "trusted node source does not match stored import"
            );
            ensure!(
                block_height >= state.start_height
                    && state
                        .imported_through
                        .is_some_and(|through| block_height <= through),
                "bundle root is outside imported block-index coverage"
            );
            store.bundle_status(&root_id).await
        })
        .await
        .context("bundle metadata lookup timed out")??;
        if status.is_some_and(|(_, _, complete, _)| complete) {
            return Ok(0);
        }

        if let Some(facts) = facts {
            ensure!(
                facts.object.id.as_slice() == root_id
                    && facts.object.kind == 0
                    && facts.object.data_size == content.len() as u128,
                "authenticated bundle root metadata does not match verified content"
            );
            ensure!(
                facts.object.tags.len() == tags.len(),
                "authenticated bundle root tags differ"
            );
            for (tag, (name, value)) in tags.iter().zip(&facts.object.tags) {
                ensure!(
                    decode_b64(&tag.name, "tag name")? == *name
                        && decode_b64(&tag.value, "tag value")? == *value,
                    "authenticated bundle root tags differ"
                );
            }
            timeout(deadline, async {
                let (_, block) = store
                    .block_pair(block_height)
                    .await?
                    .context("bundle root has no imported canonical block pair")?;
                ensure!(
                    block.hash.as_slice() == facts.block_hash,
                    "authenticated bundle root block changed"
                );
                store
                    .record_bundle_root(
                        &block,
                        facts.timestamp,
                        &facts.transaction_ids,
                        &facts.object,
                        &gateway.config.trusted_node_url,
                    )
                    .await
            })
            .await
            .context("recording authenticated bundle root timed out")??;
        } else if status.is_none() {
            import_metadata(gateway, store, block_height, block_height).await?;
        }
        let (height, size, complete, stored_format) = match status {
            Some(status) => status,
            None => timeout(deadline, store.bundle_status(&root_id))
                .await
                .context("bundle metadata lookup timed out")??
                .context("bundle root lacks completed canonical metadata")?,
        };
        ensure!(
            height == block_height && size == content.len() as u128 && stored_format == format,
            "canonical bundle root metadata does not match verified content"
        );
        if complete {
            return Ok(0);
        }

        persist_bundle(
            gateway,
            store,
            pre_intern,
            &root_id,
            content,
            format,
            block_height,
            cache_hit,
            reused_facts,
        )
        .await
    })
    .await
    .with_context(|| format!("indexing bundle {encoded_id} timed out"))?
}

pub(crate) async fn index_streamed_bundle(
    gateway: &Gateway,
    store: &mut BlockStore,
    pre_intern: Option<TagPreInterner<'_>>,
    id: &[u8; 32],
    height: u64,
) -> Result<u64> {
    let prepared = timeout(gateway.config.request_timeout, async {
        let state = store
            .state()
            .await?
            .context("block index is not initialized")?;
        ensure!(
            state.source == gateway.config.trusted_node_url,
            "trusted node source does not match stored import"
        );
        let status = store
            .bundle_status(id)
            .await?
            .context("bundle lacks canonical metadata")?;
        ensure!(status.0 == height, "bundle root canonical height changed");
        let data_root = store.bundle_data_root(id).await?;
        Ok::<_, anyhow::Error>((status, data_root))
    })
    .await
    .context("preparing streamed bundle timed out")??;
    let ((_, size, complete, format), data_root) = prepared;
    if complete {
        return Ok(0);
    }
    let encoded = URL_SAFE_NO_PAD.encode(id);
    let Some(data_root) = data_root.filter(|root| !root.is_empty()) else {
        let root = gateway.retrieve_direct_with_tags(&encoded).await?;
        return index_bundle_content(gateway, store, pre_intern, root).await;
    };
    let geometry = timeout(gateway.config.request_timeout, async {
        let (previous, block) = store
            .block_pair(height)
            .await?
            .context("bundle block anchors unavailable")?;
        let offset: crate::TxOffset = gateway
            .get_json(&gateway.config.archive_url, &format!("tx/{encoded}/offset"))
            .await?;
        ensure!(
            parse_u128(&offset.size, "offset data size")? == size,
            "transaction size and offset size differ"
        );
        let end_offset = parse_u128(&offset.offset, "transaction end offset")?;
        let first_offset = end_offset
            .checked_sub(size)
            .and_then(|start| start.checked_add(1))
            .context("transaction offset underflow")?;
        ensure!(
            first_offset > previous.weave_size && end_offset <= block.weave_size,
            "transaction offset outside anchored block"
        );
        Ok::<_, anyhow::Error>(crate::Geometry {
            tx_root: block
                .tx_root
                .as_slice()
                .try_into()
                .context("invalid anchored transaction root")?,
            data_root: data_root
                .as_slice()
                .try_into()
                .context("invalid signed data root")?,
            block_weave_size: block.weave_size,
            previous_weave_size: previous.weave_size,
            first_offset,
            end_offset,
            data_size: size,
        })
    })
    .await
    .context("preparing bundle chunk geometry timed out")??;
    let content = crate::content::Content::streamed(
        crate::streaming::ChunkSource::new(gateway, geometry),
        usize::try_from(size).context("bundle size exceeds addressable range")?,
    );
    persist_bundle(
        gateway, store, pre_intern, id, content, format, height, false, false,
    )
    .await
}

/// A bundle worker's second connection. It resolves the next batch's tag dictionary
/// entries while the current batch commits on the worker's main connection.
pub(crate) struct TagPreInterner<'a> {
    pub(crate) store: &'a mut BlockStore,
    /// Shared by every worker, so pre-interning adds bounded lookup concurrency.
    pub(crate) permits: &'a tokio::sync::Semaphore,
}

impl TagPreInterner<'_> {
    /// Commits the dictionary entries `objects` need and returns their mappings, or
    /// `None` when the batch commit has to resolve them itself.
    async fn resolve(
        &mut self,
        gateway: &Gateway,
        objects: &[ObjectMetadata],
    ) -> Result<Option<ResolvedBatchTags>> {
        if objects.is_empty() {
            return Ok(None);
        }
        let result = {
            // Waiting for admission must not consume the database timeout.
            let _permit = self
                .permits
                .acquire()
                .await
                .context("tag pre-intern admission closed")?;
            timeout(
                gateway.config.request_timeout,
                self.store.intern_tags_owned(objects),
            )
            .await
            .context("pre-interning bundle tags timed out")
            .and_then(|result| result)
        };
        let error = match result {
            Ok(tags) => return Ok(Some(tags)),
            Err(error) => error,
        };
        // Pre-interning only saves time. After a transient failure the commit resolves
        // the same tags itself. Any other failure fails the bundle here.
        let Some(kind) = transient_commit_error(&error) else {
            return Err(error.context("pre-interning bundle tags"));
        };
        if kind == TransientCommitError::DeadlineElapsed {
            // The abandoned statement may still be running on this connection.
            *self.store = self
                .store
                .reconnect()
                .await
                .context("reconnecting the tag pre-intern connection")?;
        }
        eprintln!("pre-interning bundle tags fell back to the commit ({kind:?}): {error:#}");
        Ok(None)
    }
}

/// Pre-interning is on unless AR_IO_PRE_INTERN_TAGS is `0` or `false`.
pub(crate) fn pre_intern_tags_enabled() -> bool {
    pre_intern_tags_setting(std::env::var("AR_IO_PRE_INTERN_TAGS").ok().as_deref())
}

fn pre_intern_tags_setting(value: Option<&str>) -> bool {
    !value.is_some_and(|value| {
        let value = value.trim();
        value == "0" || value.eq_ignore_ascii_case("false")
    })
}

// Transient database failures are retried in place this many times per batch.
const MAX_TRANSIENT_COMMIT_RETRIES: usize = 3;
const TRANSIENT_COMMIT_BACKOFF: [Duration; MAX_TRANSIENT_COMMIT_RETRIES] = [
    Duration::from_millis(500),
    Duration::from_millis(1500),
    Duration::from_millis(3000),
];
// A batch that ran out of time is halved down to this many occurrences per commit.
const MIN_SPLIT_BATCH_LOCATIONS: usize = 256;

/// The database ran out of time or could not take a lock. That proves nothing about
/// the batch, so the same commit can be tried again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransientCommitError {
    /// 57014: the server cancelled a statement, normally at statement_timeout.
    QueryCanceled,
    /// 55P03: a lock wait exceeded lock_timeout.
    LockNotAvailable,
    /// 40P01: the server chose this transaction as the deadlock victim.
    DeadlockDetected,
    /// A client-side deadline elapsed, so the statement may still be running.
    DeadlineElapsed,
}

impl TransientCommitError {
    /// Out of time rather than waiting on a lock, so a smaller batch can help.
    fn timed_out(self) -> bool {
        matches!(self, Self::QueryCanceled | Self::DeadlineElapsed)
    }
}

fn transient_sqlstate(code: &SqlState) -> Option<TransientCommitError> {
    if *code == SqlState::QUERY_CANCELED {
        Some(TransientCommitError::QueryCanceled)
    } else if *code == SqlState::LOCK_NOT_AVAILABLE {
        Some(TransientCommitError::LockNotAvailable)
    } else if *code == SqlState::T_R_DEADLOCK_DETECTED {
        Some(TransientCommitError::DeadlockDetected)
    } else {
        None
    }
}

fn transient_commit_error(error: &anyhow::Error) -> Option<TransientCommitError> {
    error.chain().find_map(|cause| {
        if cause.is::<tokio::time::error::Elapsed>() {
            return Some(TransientCommitError::DeadlineElapsed);
        }
        cause
            .downcast_ref::<tokio_postgres::Error>()
            .and_then(tokio_postgres::Error::code)
            .and_then(transient_sqlstate)
    })
}

type BundleBatch = (Vec<ObjectMetadata>, Vec<BundleLocation>, bool);

/// Whether every occurrence follows its parent when both are in `locations`.
fn parents_precede_children(locations: &[BundleLocation]) -> bool {
    let positions: HashMap<&[u128], usize> = locations
        .iter()
        .enumerate()
        .map(|(index, location)| (location.path.as_slice(), index))
        .collect();
    locations.iter().enumerate().all(|(index, location)| {
        location
            .path
            .split_last()
            .and_then(|(_, parent)| positions.get(parent))
            .is_none_or(|parent| *parent < index)
    })
}

/// Splits a verified batch into ordered parts of at most `max_locations` occurrences.
///
/// Traversal emits a nested bundle before its children, and the store resolves a
/// parent from the same or an earlier commit, so parts keep the traversal order.
/// Each part carries the metadata its occurrences reference, and only the last part
/// can complete the bundle.
fn split_bundle_batch(
    objects: &[ObjectMetadata],
    locations: &[BundleLocation],
    complete: bool,
    max_locations: usize,
) -> Vec<BundleBatch> {
    // A batch that ever put a child first stays whole instead of losing its parent.
    let max_locations = if parents_precede_children(locations) {
        max_locations.max(1)
    } else {
        locations.len().max(1)
    };
    // Every distinct version of an ID is kept, so conflicting metadata still reaches
    // the store's conflict check.
    let mut metadata: HashMap<&[u8], Vec<&ObjectMetadata>> = HashMap::new();
    for object in objects {
        let versions = metadata.entry(object.id.as_slice()).or_default();
        if !versions.contains(&object) {
            versions.push(object);
        }
    }
    // Metadata without an occurrence stays in the first part, where the store rejects it.
    let located: std::collections::HashSet<&[u8]> = locations
        .iter()
        .map(|location| location.id.as_slice())
        .collect();
    let mut unlocated: Vec<ObjectMetadata> = objects
        .iter()
        .filter(|object| !located.contains(object.id.as_slice()))
        .cloned()
        .collect();
    let count = locations.len().div_ceil(max_locations);
    let mut parts: Vec<BundleBatch> = locations
        .chunks(max_locations)
        .enumerate()
        .map(|(index, part)| {
            let mut part_objects = std::mem::take(&mut unlocated);
            let mut referenced = std::collections::HashSet::new();
            for location in part {
                if referenced.insert(location.id.as_slice())
                    && let Some(versions) = metadata.get(location.id.as_slice())
                {
                    part_objects.extend(versions.iter().map(|object| (*object).clone()));
                }
            }
            (part_objects, part.to_vec(), complete && index + 1 == count)
        })
        .collect();
    if parts.is_empty() {
        // An empty batch still records progress or completion.
        parts.push((unlocated, Vec::new(), complete));
    }
    parts
}

/// Commits one verified batch, retrying transient database failures in place. A
/// batch that ran out of time is retried as smaller ordered parts.
///
/// Every attempt is a fresh transaction that repeats the store's checks. A part the
/// server committed despite an elapsed client deadline replays unchanged.
async fn commit_bundle_batch_with_retry(
    gateway: &Gateway,
    store: &mut BlockStore,
    root_id: &[u8; 32],
    objects: &[ObjectMetadata],
    locations: &[BundleLocation],
    complete: bool,
    mut pre_interned: Option<ResolvedBatchTags>,
) -> Result<()> {
    use std::{borrow::Cow, collections::VecDeque};
    let mut parts = VecDeque::from([(Cow::Borrowed(objects), Cow::Borrowed(locations), complete)]);
    let mut retries = 0;
    while let Some((objects, locations, complete)) = parts.front() {
        let occurrences = locations.len();
        let attempt = crate::profiling::measure(crate::profiling::Stage::Persistence, async {
            // Waiting for a writer must not consume the database commit timeout. The
            // permit is released again before any backoff.
            let _writer = gateway
                .bundle_writers
                .acquire()
                .await
                .context("bundle writer admission closed")?;
            timeout(
                gateway.config.request_timeout,
                // Pre-interned tags cover the whole batch and are spent on its first
                // attempt. Later attempts resolve through the shared dictionary cache.
                store.commit_bundle_batch_with_tags(
                    root_id,
                    objects,
                    locations,
                    *complete,
                    pre_interned.take(),
                ),
            )
            .await
            .context("committing bundle metadata timed out")?
        })
        .await;
        let Err(error) = attempt else {
            parts.pop_front();
            continue;
        };
        let Some(kind) = transient_commit_error(&error) else {
            return Err(error);
        };
        if retries == MAX_TRANSIENT_COMMIT_RETRIES {
            return Err(error.context(format!(
                "bundle commit failed after {retries} transient retries"
            )));
        }
        let backoff = TRANSIENT_COMMIT_BACKOFF[retries];
        retries += 1;
        if kind.timed_out() && occurrences > MIN_SPLIT_BATCH_LOCATIONS {
            let limit = occurrences.div_ceil(2).max(MIN_SPLIT_BATCH_LOCATIONS);
            let mut smaller = VecDeque::new();
            for (objects, locations, complete) in parts {
                if locations.len() <= limit {
                    smaller.push_back((objects, locations, complete));
                    continue;
                }
                smaller.extend(
                    split_bundle_batch(&objects, &locations, complete, limit)
                        .into_iter()
                        .map(|(objects, locations, complete)| {
                            (Cow::Owned(objects), Cow::Owned(locations), complete)
                        }),
                );
            }
            parts = smaller;
        }
        eprintln!(
            "bundle {} commit hit a transient database failure ({kind:?}); retry {retries}/{MAX_TRANSIENT_COMMIT_RETRIES} after {}ms, {} part(s) pending: {error:#}",
            URL_SAFE_NO_PAD.encode(root_id),
            backoff.as_millis(),
            parts.len()
        );
        if kind == TransientCommitError::DeadlineElapsed {
            // The abandoned statement keeps this root's locks until the server finishes
            // or cancels it, so the retry cannot overtake it on any connection. A read
            // returns once this connection has drained. One that stays busy is replaced.
            let drained = timeout(gateway.config.request_timeout, store.state()).await;
            if !matches!(drained, Ok(Ok(_))) {
                *store = store
                    .reconnect()
                    .await
                    .context("reconnecting after a bundle commit deadline")?;
            }
        }
        tokio::time::sleep(backoff).await;
    }
    Ok(())
}

async fn persist_bundle(
    gateway: &Gateway,
    store: &mut BlockStore,
    mut pre_intern: Option<TagPreInterner<'_>>,
    root_id: &[u8; 32],
    content: crate::content::Content,
    format: crate::BundleFormat,
    height: u64,
    cache_hit: bool,
    reused_facts: bool,
) -> Result<u64> {
    let encoded_id = URL_SAFE_NO_PAD.encode(root_id);
    if let Some(profile) = crate::profiling::current() {
        profile.phase(2);
    }
    let mut traversal = BundleTraversal::new(content, root_id, format).await?;
    let batch_size = gateway.config.bundle_batch_size;
    let mut occurrences = 0;
    let started = Instant::now();
    let mut batch = next_bundle_batch(
        &mut traversal,
        batch_size,
        &gateway.config.index_filter,
        height,
    )
    .await?;
    let mut verification_time = started.elapsed();
    let mut persistence_time = Duration::ZERO;
    let mut pre_intern_time = Duration::ZERO;
    // Committed tag mappings for `batch`, resolved while the previous batch committed.
    let mut pre_interned = None;
    loop {
        let (objects, locations, complete) = batch;
        let commit = async {
            let started = Instant::now();
            commit_bundle_batch_with_retry(
                gateway,
                store,
                root_id,
                &objects,
                &locations,
                complete,
                pre_interned.take(),
            )
            .await?;
            Ok::<_, anyhow::Error>(started.elapsed())
        };
        if complete {
            persistence_time += commit.await?;
            occurrences += locations.len() as u64;
            eprintln!(
                "indexed bundle {encoded_id}: occurrences={occurrences} cache_hit={cache_hit} reused_root_facts={reused_facts} item_verification_ms={} persistence_ms={} pre_intern_ms={}",
                verification_time.as_millis(),
                persistence_time.as_millis(),
                pre_intern_time.as_millis()
            );
            return Ok(occurrences);
        }
        // Verify the next batch while this one commits. Commits stay ordered on one store.
        let verify = async {
            let started = Instant::now();
            let next = next_bundle_batch(
                &mut traversal,
                batch_size,
                &gateway.config.index_filter,
                height,
            )
            .await?;
            let verified = started.elapsed();
            // Resolve its tags on the second connection as well, so its commit holds a
            // writer permit only for the batch transaction.
            let started = Instant::now();
            let tags = match pre_intern.as_mut() {
                Some(pre_intern) => pre_intern.resolve(gateway, &next.0).await?,
                None => None,
            };
            Ok::<_, anyhow::Error>((next, tags, verified, started.elapsed()))
        };
        // A failure on either side abandons the other mid-flight. The worker replaces
        // both connections after a failed bundle, so no later root queues behind it.
        let (committed, (next, tags, verified, interned)) = tokio::try_join!(commit, verify)?;
        persistence_time += committed;
        verification_time += verified;
        pre_intern_time += interned;
        occurrences += locations.len() as u64;
        batch = next;
        pre_interned = tags;
    }
}

async fn next_bundle_batch(
    traversal: &mut BundleTraversal,
    batch_size: usize,
    filter: &crate::index_filter::IndexFilter,
    height: u64,
) -> Result<(Vec<ObjectMetadata>, Vec<BundleLocation>, bool)> {
    crate::profiling::measure(crate::profiling::Stage::Traversal, async {
        let mut objects = Vec::with_capacity(batch_size);
        let mut locations = Vec::with_capacity(batch_size);
        let mut complete = false;
        while locations.len() < batch_size {
            let Some((object, location)) = traversal.next_matching(filter, height).await? else {
                complete = true;
                break;
            };
            objects.push(object);
            locations.push(location);
        }
        Ok((objects, locations, complete))
    })
    .await
}

/// Nested bundles stay indexed so their descendants keep a stored parent.
fn filter_keeps(
    filter: &crate::index_filter::IndexFilter,
    height: u64,
    owner_address: Option<[u8; 32]>,
    tags: &[crate::ItemTag],
) -> bool {
    let nested_bundle = crate::BundleFormat::from_pairs(
        tags.iter()
            .map(|tag| (tag.name.as_ref(), tag.value.as_ref())),
    )
    .is_ok();
    nested_bundle
        || filter.matches(
            owner_address
                .as_ref()
                .map_or(&[][..], |address| address.as_slice()),
            tags,
            height,
        )
}

struct BundleFrame {
    items: BundleItems,
    id: [u8; 32],
    path: Vec<u128>,
    pending: Option<crate::BundleEntry>,
}

struct BundleTraversal {
    stack: Vec<BundleFrame>,
}

/// Authenticated bytes that fail validation fail the same way on every retry,
/// so they are skipped. Read, capacity, and unsupported-format failures still
/// fail the bundle.
fn skip_invalid(what: &str, parent: &[u8; 32], id: &[u8; 32], error: anyhow::Error) -> Result<()> {
    if crate::keeps_bundle_pending(&error) {
        return Err(error);
    }
    eprintln!(
        "skipping {what} {} in bundle {}: {error:#}",
        URL_SAFE_NO_PAD.encode(id),
        URL_SAFE_NO_PAD.encode(parent)
    );
    Ok(())
}

impl BundleTraversal {
    async fn new(
        root: crate::content::Content,
        root_id: &[u8; 32],
        format: crate::BundleFormat,
    ) -> Result<Self> {
        let items = match BundleItems::checked(root, format).await {
            Ok(items) => items,
            // JSON reads surface as plain I/O errors, so only binary framing is judged.
            Err(error) if format == crate::BundleFormat::Binary => {
                skip_invalid("binary framing of root", root_id, root_id, error)?;
                return Ok(Self { stack: Vec::new() });
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            stack: vec![BundleFrame {
                items,
                id: *root_id,
                path: Vec::new(),
                pending: None,
            }],
        })
    }

    #[cfg(test)]
    async fn next(&mut self) -> Result<Option<(ObjectMetadata, BundleLocation)>> {
        self.next_matching(&crate::index_filter::IndexFilter::default(), 0)
            .await
    }

    async fn next_matching(
        &mut self,
        filter: &crate::index_filter::IndexFilter,
        height: u64,
    ) -> Result<Option<(ObjectMetadata, BundleLocation)>> {
        while let Some(parent) = self.stack.last_mut() {
            tokio::task::yield_now().await;
            let entry = match parent.pending.take() {
                Some(entry) => Some(entry),
                None => parent.items.next().await?,
            };
            let Some(entry) = entry else {
                self.stack.pop();
                continue;
            };
            let Some(id) = entry.id().copied() else {
                continue;
            };
            let offset = entry.offset() as u128;
            let json = entry.is_json();
            let item = match entry {
                // Bundle bytes are proven against the root's data root, so an
                // item the filter rejects needs no signature check.
                crate::BundleEntry::Binary { bytes, .. } => {
                    let header = match crate::read_data_item_header(&bytes, &id).await {
                        Ok(header) => header,
                        Err(error) => {
                            skip_invalid("invalid item", &parent.id, &id, error)?;
                            continue;
                        }
                    };
                    if !filter_keeps(filter, height, header.owner_address(), &header.tags) {
                        continue;
                    }
                    match crate::verify_data_item_header(bytes, header, &id).await {
                        Ok(item) => item,
                        Err(error) => {
                            skip_invalid("invalid item", &parent.id, &id, error)?;
                            continue;
                        }
                    }
                }
                entry => {
                    let Some(item) = entry.verify(None).await? else {
                        continue;
                    };
                    let owner_address =
                        (!item.owner.is_empty()).then(|| crate::sha256(&[&item.owner]));
                    if !filter_keeps(filter, height, owner_address, &item.tags) {
                        continue;
                    }
                    item
                }
            };
            let id = item.id(&id);
            let parent_id = parent.id;
            let mut path = parent.path.clone();
            path.push(offset);
            let location = BundleLocation {
                id: id.to_vec(),
                parent_id: parent.id.to_vec(),
                path: path.clone(),
                item_offset: offset,
                item_size: item.item_size as u128,
                data_offset: item.data_offset as u128,
                json,
            };
            let metadata = item.metadata(&id);
            if let Some(format) = item.bundle_format() {
                match BundleItems::checked(item.data, format).await {
                    Ok(mut items) => {
                        if let Some(first) = items.next().await? {
                            ensure!(
                                self.stack.len() < MAX_BUNDLE_DEPTH,
                                "nested bundle exceeds maximum depth {MAX_BUNDLE_DEPTH}"
                            );
                            self.stack.push(BundleFrame {
                                items,
                                id,
                                path,
                                pending: Some(first),
                            });
                        }
                    }
                    // The item itself verified, so it stays indexed without children.
                    Err(error) if format == crate::BundleFormat::Binary => {
                        skip_invalid("binary framing of item", &parent_id, &id, error)?;
                    }
                    Err(error) => return Err(error),
                }
            }
            return Ok(Some((metadata, location)));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod bundle_tests {
    use super::*;
    use crate::{
        database::IndexedBundle,
        tests::{encode_bundle, signed_data_item},
        verify_bundle_item, verify_indexed_bundle,
    };

    const BUNDLE_TAGS: &[(&[u8], &[u8])] =
        &[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0")];

    #[tokio::test]
    async fn signed_ao_child_indexes_and_retrieves_by_signature() -> Result<()> {
        let child = include_bytes!("../tests/fixtures/ao-signed-child.bin");
        let header_id =
            crate::decode_fixed::<32>("s_X7zqM3z-QVtSwsu573ExfCrEwpXS5xAmZ2ISk0keo", "header ID")?;
        let signed_id = crate::sha256(&[&child[2..514]]);
        let mut inner = encode_bundle(&[child, child]);
        inner[64..96].copy_from_slice(&header_id);
        let (parent, parent_id) = signed_data_item(&inner, BUNDLE_TAGS);
        let bytes = encode_bundle(&[&parent]);
        let root_id = [0xad; 32];
        let mut traversal =
            BundleTraversal::new(bytes.clone().into(), &root_id, crate::BundleFormat::Binary)
                .await?;
        let (parent, parent_location) = traversal.next().await?.context("missing parent")?;
        assert_eq!(parent.id, parent_id);
        let mut previous = None;
        for expected_offset in [160, 160 + child.len()] {
            let (object, location) = traversal.next().await?.context("missing child")?;
            assert_eq!(object.id, signed_id);
            assert_eq!(location.id, signed_id);
            assert_eq!(location.parent_id, parent_id);
            assert_eq!(location.item_offset, expected_offset as u128);
            assert!(!object.owner_public_key.is_empty());
            if let Some(previous) = &previous {
                assert_eq!(&object, previous);
            }
            let indexed = IndexedBundle {
                root_id: root_id.to_vec(),
                data_size: object.data_size,
                content_type: object.content_type.clone(),
                locations: vec![parent_location.clone(), location],
            };
            let retrieved = verify_indexed_bundle(
                bytes.clone().into(),
                crate::BundleFormat::Binary,
                &signed_id,
                &indexed,
                None,
            )
            .await?;
            assert_eq!(
                crate::hex(&retrieved.body_hash),
                "966dcfa21f262c070ec7159abb86b213e0b3fb202d5839651c7c7a35aacfb7f0"
            );
            previous = Some(object);
        }
        assert!(traversal.next().await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn index_filter_skips_matching_items_but_keeps_nested_parents() -> Result<()> {
        let oracle_tags: &[(&[u8], &[u8])] = &[(b"type", b"redstone-oracles")];
        let (oracle, oracle_id) = signed_data_item(b"price", oracle_tags);
        let (plain, plain_id) = signed_data_item(b"plain", &[]);
        let (inner_oracle, inner_oracle_id) = signed_data_item(b"inner price", oracle_tags);
        let parent_tags: &[(&[u8], &[u8])] = &[
            (b"Bundle-Format", b"binary"),
            (b"Bundle-Version", b"2.0.0"),
            (b"type", b"redstone-oracles"),
        ];
        let (parent, parent_id) = signed_data_item(&encode_bundle(&[&inner_oracle]), parent_tags);
        let bytes = encode_bundle(&[&oracle, &plain, &parent]);
        let root_id = [0xae; 32];
        let filter = crate::index_filter::IndexFilter::parse(
            r#"{"not":{"and":[{"tags":[{"name":"type","value":"redstone-oracles"}]},{"blockHeight":{"max":100}}]}}"#,
        )?;
        let collect = |height: u64| {
            let bytes = bytes.clone();
            let filter = filter.clone();
            async move {
                let mut traversal =
                    BundleTraversal::new(bytes.into(), &root_id, crate::BundleFormat::Binary)
                        .await?;
                let mut kept = Vec::new();
                loop {
                    let (objects, locations, complete) =
                        next_bundle_batch(&mut traversal, 1, &filter, height).await?;
                    assert_eq!(objects.len(), locations.len());
                    kept.extend(locations);
                    if complete {
                        return Ok::<_, anyhow::Error>(kept);
                    }
                }
            }
        };
        let all = collect(101).await?;
        let ids: Vec<_> = all.iter().map(|location| location.id.clone()).collect();
        assert_eq!(
            ids,
            [oracle_id, plain_id, parent_id, inner_oracle_id].map(|id| id.to_vec())
        );
        let filtered = collect(100).await?;
        // Offsets and paths of kept items are those of the unfiltered traversal.
        assert_eq!(filtered, [all[1].clone(), all[2].clone()]);
        Ok(())
    }

    #[tokio::test]
    async fn filtered_items_are_skipped_without_signature_verification() -> Result<()> {
        let (mut oracle, _) = signed_data_item(b"price", &[(b"type", b"redstone-oracles")]);
        *oracle.last_mut().unwrap() ^= 1;
        let (plain, plain_id) = signed_data_item(b"plain", &[]);
        let bytes = encode_bundle(&[&oracle, &plain]);
        let filter = crate::index_filter::IndexFilter::parse(
            r#"{"not":{"tags":[{"name":"type","value":"redstone-oracles"}]}}"#,
        )?;
        let mut traversal = BundleTraversal::new(
            bytes.clone().into(),
            &[0xaf; 32],
            crate::BundleFormat::Binary,
        )
        .await?;
        let (objects, locations, complete) =
            next_bundle_batch(&mut traversal, 8, &filter, 0).await?;
        assert!(complete);
        assert_eq!(objects.len(), 1);
        assert_eq!(locations[0].id, plain_id.to_vec());

        let mut traversal =
            BundleTraversal::new(bytes.into(), &[0xaf; 32], crate::BundleFormat::Binary).await?;
        let unfiltered = crate::index_filter::IndexFilter::default();
        let (_, locations, complete) = next_bundle_batch(&mut traversal, 8, &unfiltered, 0).await?;
        assert!(complete);
        assert_eq!(
            locations.len(),
            1,
            "a kept item with a bad signature must not be indexed"
        );
        assert_eq!(locations[0].id, plain_id.to_vec());
        Ok(())
    }

    #[tokio::test]
    async fn invalid_items_are_skipped_and_valid_siblings_kept() -> Result<()> {
        let (mut forged, _) = signed_data_item(b"forged", &[]);
        *forged.last_mut().unwrap() ^= 1;
        let long_name = vec![b'a'; 1025];
        let (oversized, _) = signed_data_item(b"tag", &[(&long_name, b"v")]);
        // Bundle-tagged, but its table is big-endian and does not parse.
        let mut big_endian = vec![0; 32];
        big_endian[31] = 3;
        let (fake_parent, fake_parent_id) = signed_data_item(
            &big_endian,
            &[(b"bundle-format", b"binary"), (b"bundle-version", b"2.0.0")],
        );
        let (plain, plain_id) = signed_data_item(b"plain", &[]);
        let bytes = encode_bundle(&[&forged, &oversized, &fake_parent, &plain]);
        let mut traversal =
            BundleTraversal::new(bytes.into(), &[0xb0; 32], crate::BundleFormat::Binary).await?;
        let unfiltered = crate::index_filter::IndexFilter::default();
        let (_, locations, complete) = next_bundle_batch(&mut traversal, 8, &unfiltered, 0).await?;
        assert!(complete);
        let ids: Vec<_> = locations
            .iter()
            .map(|location| location.id.clone())
            .collect();
        assert_eq!(ids, [fake_parent_id, plain_id].map(|id| id.to_vec()));
        Ok(())
    }

    #[tokio::test]
    async fn unsupported_signature_types_keep_the_bundle_pending() -> Result<()> {
        let (unknown, _) = signed_data_item(b"future", &[]);
        let (plain, _) = signed_data_item(b"plain", &[]);
        let mut bytes = encode_bundle(&[&plain, &unknown]);
        let start = bytes.len() - unknown.len();
        bytes[start..start + 2].copy_from_slice(&99u16.to_le_bytes());
        let mut traversal =
            BundleTraversal::new(bytes.into(), &[0xb3; 32], crate::BundleFormat::Binary).await?;
        let unfiltered = crate::index_filter::IndexFilter::default();
        let Err(error) = next_bundle_batch(&mut traversal, 8, &unfiltered, 0).await else {
            anyhow::bail!("an unsupported signature type was skipped as invalid");
        };
        ensure!(error.is::<crate::UnsupportedSignatureType>(), "{error:#}");
        Ok(())
    }

    #[tokio::test]
    async fn unreadable_bundle_bytes_fail_instead_of_completing_empty() -> Result<()> {
        use std::sync::atomic::Ordering;
        let (item, _) = signed_data_item(b"payload", &[]);
        let bytes = encode_bundle(&[&item]);
        let tags: &[(&[u8], &[u8])] = &[];
        let (gateway, _, corrupt, server, _) =
            crate::tests::retrieval_fixture(&bytes, tags, None).await;
        corrupt.store(true, Ordering::SeqCst);
        let end = crate::tests::note(bytes.len() as u128);
        let data_root = crate::hash_leaf(&crate::sha256(&[&bytes]), &end);
        let geometry = crate::Geometry {
            tx_root: crate::hash_leaf(&data_root, &end),
            data_root,
            block_weave_size: bytes.len() as u128,
            previous_weave_size: 0,
            first_offset: 1,
            end_offset: bytes.len() as u128,
            data_size: bytes.len() as u128,
        };
        let content = crate::content::Content::streamed(
            crate::streaming::ChunkSource::new(&gateway, geometry),
            bytes.len(),
        );
        let result = BundleTraversal::new(content, &[0xb2; 32], crate::BundleFormat::Binary).await;
        server.abort();
        let Err(error) = result else {
            anyhow::bail!("an unreadable root was treated as invalid framing");
        };
        ensure!(
            error.is::<crate::Unavailable>(),
            "read failure lost its marker: {error:#}"
        );
        Ok(())
    }

    fn test_object(id: u8) -> ObjectMetadata {
        ObjectMetadata {
            id: vec![id; 32],
            kind: 1,
            signature: vec![id; 8],
            anchor: Vec::new(),
            owner_address: vec![0xee; 32],
            owner_public_key: vec![0xee; 8],
            target: Vec::new(),
            data_size: 1,
            content_type: None,
            content_encoding: None,
            signature_type: 1,
            format: None,
            quantity: None,
            reward: None,
            denomination: None,
            data_root: None,
            tags: vec![(b"name".to_vec(), vec![id])],
        }
    }

    fn test_location(id: u8, parent: u8, path: &[u128]) -> BundleLocation {
        BundleLocation {
            id: vec![id; 32],
            parent_id: vec![parent; 32],
            path: path.to_vec(),
            item_offset: path[path.len() - 1],
            item_size: 2,
            data_offset: 1,
            json: false,
        }
    }

    #[tokio::test]
    async fn split_batches_keep_traversal_order_metadata_and_completion() -> Result<()> {
        let (leaf, leaf_id) = signed_data_item(b"leaf", &[]);
        let (nested, nested_id) = signed_data_item(&encode_bundle(&[&leaf, &leaf]), BUNDLE_TAGS);
        let (plain, plain_id) = signed_data_item(b"plain", &[]);
        let root = encode_bundle(&[&nested, &plain, &nested]);
        let mut traversal =
            BundleTraversal::new(root.into(), &[0xc1; 32], crate::BundleFormat::Binary).await?;
        let unfiltered = crate::index_filter::IndexFilter::default();
        let (objects, locations, complete) =
            next_bundle_batch(&mut traversal, 16, &unfiltered, 0).await?;
        assert!(complete);
        // Depth-first: every nested bundle is followed by its own children.
        let ids: Vec<_> = locations
            .iter()
            .map(|location| location.id.as_slice())
            .collect();
        assert_eq!(
            ids,
            [
                nested_id, leaf_id, leaf_id, plain_id, nested_id, leaf_id, leaf_id
            ]
            .iter()
            .map(|id| id.as_slice())
            .collect::<Vec<_>>()
        );
        assert!(parents_precede_children(&locations));
        for max_locations in 1..=locations.len() + 1 {
            for complete in [false, true] {
                let parts = split_bundle_batch(&objects, &locations, complete, max_locations);
                assert_eq!(parts.len(), locations.len().div_ceil(max_locations));
                let rejoined: Vec<_> = parts.iter().flat_map(|part| part.1.clone()).collect();
                assert_eq!(rejoined, locations, "parts must keep the traversal order");
                let mut committed = std::collections::HashSet::new();
                for (index, (part_objects, part_locations, part_complete)) in
                    parts.iter().enumerate()
                {
                    assert!(part_locations.len() <= max_locations);
                    assert_eq!(*part_complete, complete && index + 1 == parts.len());
                    let mut referenced: Vec<&[u8]> = Vec::new();
                    for location in part_locations {
                        if !referenced.contains(&location.id.as_slice()) {
                            referenced.push(&location.id);
                        }
                        // A child's parent is committed by this part or an earlier one.
                        let (_, parent) = location.path.split_last().unwrap();
                        assert!(
                            parent.is_empty() || committed.contains(parent),
                            "a child was split ahead of its parent"
                        );
                        committed.insert(location.path.as_slice());
                    }
                    // One copy of the metadata per ID the part references, and nothing else.
                    let carried: Vec<_> = part_objects
                        .iter()
                        .map(|object| object.id.as_slice())
                        .collect();
                    assert_eq!(carried, referenced);
                    assert!(part_objects.iter().all(|object| objects.contains(object)));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn split_batches_keep_metadata_the_store_has_to_reject() {
        let mut conflicting = test_object(1);
        conflicting.data_size += 1;
        // ID 1 has two versions and ID 9 has no occurrence.
        let objects = [
            test_object(1),
            test_object(2),
            conflicting.clone(),
            test_object(9),
        ];
        let locations = [
            test_location(1, 0, &[100]),
            test_location(2, 0, &[200]),
            test_location(1, 0, &[300]),
        ];
        let parts = split_bundle_batch(&objects, &locations, true, 2);
        assert_eq!(parts.len(), 2);
        assert_eq!(
            parts[0].0,
            [
                test_object(9),
                test_object(1),
                conflicting.clone(),
                test_object(2)
            ]
        );
        assert_eq!(parts[0].1, locations[..2]);
        assert_eq!(parts[1].0, [test_object(1), conflicting]);
        assert_eq!(parts[1].1, locations[2..]);
        assert_eq!((parts[0].2, parts[1].2), (false, true));
    }

    #[test]
    fn split_batches_stay_whole_when_empty_or_out_of_order() {
        for complete in [false, true] {
            assert_eq!(
                split_bundle_batch(&[], &[], complete, 256),
                [(Vec::new(), Vec::new(), complete)]
            );
        }
        // A child ahead of its parent would lose it if the batch were cut between them.
        let locations = [
            test_location(2, 1, &[100, 50]),
            test_location(1, 0, &[100]),
            test_location(3, 0, &[300]),
        ];
        let objects = [test_object(2), test_object(1), test_object(3)];
        assert!(!parents_precede_children(&locations));
        assert_eq!(
            split_bundle_batch(&objects, &locations, true, 1),
            [(objects.to_vec(), locations.to_vec(), true)]
        );
        // A zero limit still makes progress.
        let parts = split_bundle_batch(&objects[1..], &locations[1..], false, 0);
        assert_eq!(parts.len(), 2);
    }

    /// Fails one query through a minimal PostgreSQL wire peer. Without a database that
    /// is the only way to obtain a client error that carries a SQLSTATE.
    async fn postgres_error(code: &str) -> tokio_postgres::Error {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fields = format!("SERROR\0VERROR\0C{code}\0Mrejected\0\0");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // The startup packet has no type byte. Accept it and report an idle session.
            let length = socket.read_u32().await.unwrap() as usize;
            socket.read_exact(&mut vec![0; length - 4]).await.unwrap();
            socket
                .write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")
                .await
                .unwrap();
            // Answer the simple query with ErrorResponse and ReadyForQuery.
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.unwrap();
            let length = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
            socket.read_exact(&mut vec![0; length - 4]).await.unwrap();
            let mut reply = vec![b'E'];
            reply.extend((fields.len() as u32 + 4).to_be_bytes());
            reply.extend(fields.as_bytes());
            reply.extend(b"Z\0\0\0\x05I");
            socket.write_all(&reply).await.unwrap();
            // Hold the socket until the client hangs up.
            let _ = socket.read(&mut header).await;
        });
        let (client, connection) = tokio_postgres::connect(
            &format!("host=127.0.0.1 port={port} user=test"),
            tokio_postgres::NoTls,
        )
        .await
        .unwrap();
        let driver = tokio::spawn(connection);
        let error = client.batch_execute("SELECT 1").await.unwrap_err();
        drop(client);
        let _ = driver.await;
        server.await.unwrap();
        error
    }

    #[tokio::test]
    async fn only_timeouts_lock_failures_and_deadlocks_are_transient() {
        use TransientCommitError::*;
        for (code, transient) in [
            ("57014", Some(QueryCanceled)),
            ("55P03", Some(LockNotAvailable)),
            ("40P01", Some(DeadlockDetected)),
            ("23505", None),
            ("23503", None),
        ] {
            assert_eq!(
                transient_sqlstate(&SqlState::from_code(code)),
                transient,
                "{code}"
            );
            // The store's client errors reach the indexer under added context.
            let error = anyhow::Error::from(postgres_error(code).await)
                .context("committing bundle metadata");
            assert_eq!(transient_commit_error(&error), transient, "{code}");
        }
        assert_eq!(
            transient_commit_error(&anyhow::anyhow!("conflicting immutable object metadata")),
            None
        );
        let elapsed = timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .unwrap_err();
        let error = anyhow::Error::from(elapsed).context("committing bundle metadata timed out");
        assert_eq!(transient_commit_error(&error), Some(DeadlineElapsed));
        assert!(QueryCanceled.timed_out() && DeadlineElapsed.timed_out());
        assert!(!LockNotAvailable.timed_out() && !DeadlockDetected.timed_out());
    }

    #[test]
    fn pre_interning_is_on_unless_explicitly_disabled() {
        for value in [None, Some(""), Some("1"), Some("true"), Some("yes")] {
            assert!(pre_intern_tags_setting(value), "{value:?}");
        }
        for value in ["0", "false", "FALSE", " false "] {
            assert!(!pre_intern_tags_setting(Some(value)), "{value:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires ar_io_rust_test; takes a temporary bundle-progress table lock"]
    async fn bundle_writer_limit_bounds_commits_and_releases_on_cancel() -> Result<()> {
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
        let mut config = crate::Config::new(
            "http://127.0.0.1:1",
            "http://127.0.0.1:1",
            vec!["http://127.0.0.1:1".into()],
            Duration::from_secs(10),
            1,
            1024,
        )?;
        config.index_writers = 2;
        let gateway = Gateway::new(config)?;
        // Distinct roots keep every admitted commit waiting on the table lock itself
        // instead of behind another commit's root lock.
        let root_ids: Vec<[u8; 32]> = (0..crate::background::INDEX_WORKERS as u8)
            .map(|index| crate::sha256(&[b"bundle-writer-admission-test", &[index]]))
            .collect();
        let ids: Vec<&[u8]> = root_ids.iter().map(|id| id.as_slice()).collect();
        let exists: bool = client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM public.objects WHERE id=ANY($1))",
                &[&ids],
            )
            .await?
            .get(0);
        ensure!(!exists, "writer admission fixture ID already exists");
        let mut stores = Vec::new();
        for root_id in &root_ids {
            stores.push((BlockStore::connect(&url).await?, *root_id));
        }
        let lock = client.transaction().await?;
        lock.batch_execute(
            "SET LOCAL lock_timeout='1s'; LOCK TABLE public.bundle_progress IN ACCESS EXCLUSIVE MODE",
        ).await?;
        let pid: i32 = lock.query_one("SELECT pg_backend_pid()", &[]).await?.get(0);
        let mut jobs = tokio::task::JoinSet::new();
        for (mut store, root_id) in stores {
            let gateway = gateway.clone();
            jobs.spawn(async move {
                persist_bundle(
                    &gateway,
                    &mut store,
                    None,
                    &root_id,
                    encode_bundle(&[]).into(),
                    crate::BundleFormat::Binary,
                    0,
                    false,
                    false,
                )
                .await
            });
        }
        let observe = async {
            let mut settling = None;
            loop {
                lock.query_one("SELECT pg_stat_clear_snapshot()", &[])
                    .await?;
                let blocked: i64 = lock
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity
                     WHERE $1=ANY(pg_blocking_pids(pid))
                       AND datname=current_database() AND backend_type='client backend'",
                        &[&pid],
                    )
                    .await?
                    .get(0);
                ensure!(
                    blocked <= 2,
                    "bundle commits exceeded the configured writer limit"
                );
                if blocked == 2 {
                    let since = settling.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_millis(50) {
                        return Ok::<_, anyhow::Error>(());
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            result = jobs.join_next() => anyhow::bail!("bundle commit exited while blocked: {result:?}"),
            result = timeout(Duration::from_secs(3), observe) => {
                result.context("configured bundle writers did not enter transactions")??;
            }
        }
        jobs.abort_all();
        while let Some(result) = jobs.join_next().await {
            ensure!(
                result.is_err_and(|error| error.is_cancelled()),
                "blocked commit was not cancelled"
            );
        }
        lock.rollback().await?;
        let mut store = BlockStore::connect(&url).await?;
        let error = timeout(
            Duration::from_secs(3),
            persist_bundle(
                &gateway,
                &mut store,
                None,
                &root_ids[0],
                encode_bundle(&[]).into(),
                crate::BundleFormat::Binary,
                0,
                false,
                false,
            ),
        )
        .await
        .context("cancelled commits retained writer admission")?
        .expect_err("missing bundle root was accepted");
        ensure!(
            format!("{error:#}").contains("bundle root lacks completed canonical metadata"),
            "retry did not reach bundle validation: {error:#}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires ar_io_rust_test; takes a temporary bundle-progress table lock"]
    async fn bundle_commit_retries_transient_failures_in_place() -> Result<()> {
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
        let root_id = crate::sha256(&[b"bundle-commit-retry-test"]);
        let exists: bool = client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM public.objects WHERE id=$1)",
                &[&&root_id[..]],
            )
            .await?
            .get(0);
        ensure!(!exists, "commit retry fixture ID already exists");
        // With a 1s deadline the client gives up first and waits for its abandoned
        // statement. With a long one the server's 5s lock_timeout fails the statement.
        for deadline in [1, 30] {
            let gateway = Gateway::new(crate::Config::new(
                "http://127.0.0.1:1",
                "http://127.0.0.1:1",
                vec!["http://127.0.0.1:1".into()],
                Duration::from_secs(deadline),
                1,
                1024,
            )?)?;
            let mut store = BlockStore::connect(&url).await?;
            let lock = client.transaction().await?;
            lock.batch_execute(
                "SET LOCAL lock_timeout='1s'; LOCK TABLE public.bundle_progress IN ACCESS EXCLUSIVE MODE",
            ).await?;
            let pid: i32 = lock.query_one("SELECT pg_backend_pid()", &[]).await?.get(0);
            let mut job = tokio::spawn(async move {
                let result = persist_bundle(
                    &gateway,
                    &mut store,
                    None,
                    &root_id,
                    encode_bundle(&[]).into(),
                    crate::BundleFormat::Binary,
                    0,
                    false,
                    false,
                )
                .await;
                (store, result)
            });
            let wait_for_blocked = async |expected: i64| {
                loop {
                    lock.query_one("SELECT pg_stat_clear_snapshot()", &[])
                        .await?;
                    let blocked: i64 = lock
                        .query_one(
                            "SELECT count(*) FROM pg_stat_activity
                             WHERE $1=ANY(pg_blocking_pids(pid))
                               AND datname=current_database() AND backend_type='client backend'",
                            &[&pid],
                        )
                        .await?
                        .get(0);
                    if blocked == expected {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::select! {
                result = &mut job => anyhow::bail!(
                    "bundle commit exited while blocked: {:?}",
                    result.map(|(_, result)| result)
                ),
                result = timeout(Duration::from_secs(10), async {
                    wait_for_blocked(1).await?;
                    if deadline == 1 {
                        // Nothing shows the client deadline, so outwait it.
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                        Ok(())
                    } else {
                        wait_for_blocked(0).await
                    }
                }) => result.context("the first commit attempt did not fail while blocked")??,
            }
            lock.rollback().await?;
            let (store, result) = timeout(Duration::from_secs(10), job)
                .await
                .context("the retried commit did not finish after unlocking")??;
            let error = result.expect_err("missing bundle root was accepted");
            ensure!(
                format!("{error:#}").contains("bundle root lacks completed canonical metadata"),
                "a transient failure was not retried up to bundle validation: {error:#}"
            );
            ensure!(
                !store.bundle_complete(&root_id).await?,
                "the retried connection is unusable"
            );
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; fixture rows are removed after the check"]
    async fn json_bundle_database_roundtrip_preserves_existing_rows() -> Result<()> {
        use futures_util::FutureExt;
        let url = std::env::var("DATABASE_URL")?;
        let mut store = BlockStore::connect(&url).await?;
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
        let bytes = include_bytes!("../tests/fixtures/json-binary-nested.json").to_vec();
        let root_id = [0xa7; 32];
        let earlier_root_id = [0xa8; 32];
        let mut traversal =
            BundleTraversal::new(bytes.clone().into(), &root_id, crate::BundleFormat::Json).await?;
        let mut objects = Vec::new();
        let mut locations = Vec::new();
        while let Some((object, location)) = traversal.next().await? {
            objects.push(object);
            locations.push(location);
        }
        let leaf_id = locations.last().context("missing fixture leaf")?.id.clone();
        // Only the test's L1 membership is synthetic; child signatures are verified above.
        let mut root = objects.first().context("missing fixture item")?.clone();
        root.id = root_id.to_vec();
        root.kind = 0;
        root.format = Some(2);
        root.quantity = Some("0".into());
        root.reward = Some("0".into());
        root.denomination = Some(0);
        root.data_root = Some(vec![0; 32]);
        root.data_size = bytes.len() as u128;
        root.tags = vec![
            (b"Bundle-Format".to_vec(), b"json".to_vec()),
            (b"Bundle-Version".to_vec(), b"1.0.0".to_vec()),
        ];
        let mut ids: Vec<_> = objects.iter().map(|object| object.id.clone()).collect();
        ids.push(root.id.clone());
        ids.push(earlier_root_id.to_vec());
        ids.sort();
        ids.dedup();
        let occupied: bool = client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM public.objects WHERE id=ANY($1::bytea[]))",
                &[&ids],
            )
            .await?
            .get(0);
        ensure!(
            !occupied,
            "JSON fixture IDs already exist; refusing to modify them"
        );
        let owner_ids: Vec<_> = objects
            .iter()
            .map(|object| object.owner_address.clone())
            .collect();
        let owners: Vec<(Vec<u8>, Option<Vec<u8>>)> = client
            .query(
                "SELECT address,public_key FROM public.owners WHERE address=ANY($1::bytea[])",
                &[&owner_ids],
            )
            .await?
            .into_iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        let limits = client.query_one(
            "SELECT coalesce((SELECT max(key) FROM public.tag_names),0), coalesce((SELECT max(key) FROM public.tag_values),0)", &[]
        ).await?;
        let name_limit: i64 = limits.get(0);
        let value_limit: i64 = limits.get(1);
        let counts = "SELECT ARRAY[
            (SELECT count(*) FROM public.objects), (SELECT count(*) FROM public.owners),
            (SELECT count(*) FROM public.tag_names), (SELECT count(*) FROM public.tag_values),
            (SELECT coalesce(sum(octet_length(refs)/16),0)::bigint FROM public.object_tags), (SELECT count(*) FROM public.item_locations),
            (SELECT count(*) FROM public.bundle_progress), (SELECT count(*) FROM public.canonical_placements),
            (SELECT count(*) FROM public.block_transactions)]";
        let before: Vec<i64> = client.query_one(counts, &[]).await?.get(0);
        let outcome = std::panic::AssertUnwindSafe(async {
            let block = client.query_one(
                "SELECT c.height,c.block_hash FROM public.canonical_blocks c
                 JOIN public.blocks b ON b.hash=c.block_hash AND b.timestamp IS NOT NULL
                 JOIN public.block_index_state s ON s.singleton AND c.height>s.start_height AND c.height<=s.imported_through
                 ORDER BY c.height LIMIT 1", &[]
            ).await?;
            let height: i64 = block.get(0);
            let hash: Vec<u8> = block.get(1);
            let position: i32 = client.query_one(
                "SELECT coalesce(max(position),-1)+2 FROM public.block_transactions WHERE block_hash=$1", &[&hash]
            ).await?.get(0);
            store.record_objects(std::slice::from_ref(&root)).await?;
            let root_key: i64 = client.query_one("SELECT key FROM public.objects WHERE id=$1", &[&&root_id[..]]).await?.get(0);
            client.execute(
                "INSERT INTO public.block_transactions(block_hash,position,object_key) VALUES($1,$2,$3)", &[&hash,&position,&root_key]
            ).await?;
            client.execute(
                "INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id) VALUES($1,$2,$3,0,$4)",
                &[&root_key,&height,&position,&&root_id[..]]
            ).await?;
            let mut cursor_id = root_id;
            cursor_id[31] -= 1;
            let cursor = crate::database::BundleCursor {
                height, position, kind: 0, id: cursor_id.to_vec(),
            };
            let discovered = store.pending_bundles_after(Some(&cursor), Some((height as u64, height as u64)), false).await?
                .roots.into_iter().next().context("JSON root was not discovered")?;
            ensure!(discovered.0 == root_id && discovered.2 == bytes.len() as u128, "wrong JSON discovery result");
            let parent_id = &locations.iter().find(|location| location.path.len()>1)
                .context("fixture lacks a nested parent")?.parent_id;
            ensure!(objects.iter().any(|object| &object.id == parent_id), "fixture lacks parent metadata");
            let mut corrupted = objects.clone();
            let before_parent_checks: Vec<i64> = client.query_one(counts, &[]).await?.get(0);
            for tags in [
                Vec::new(),
                vec![(b"Bundle-Format".to_vec(), b"binary".to_vec()),
                     (b"Bundle-Version".to_vec(), b"2.0.0".to_vec()),
                     (b"Bundle-Format".to_vec(), b"json".to_vec()),
                     (b"Bundle-Version".to_vec(), b"1.0.0".to_vec())],
            ] {
                for object in &mut corrupted {
                    if &object.id == parent_id {
                        object.tags.clone_from(&tags);
                    }
                }
                let error = store.commit_bundle_batch(&root_id, &corrupted, &locations, true).await
                    .expect_err("invalid parent format was accepted");
                ensure!(format!("{error:#}").contains("invalid nested bundle parent"),
                    "unexpected parent validation error: {error:#}");
                ensure!(client.query_one(counts, &[]).await?.get::<_, Vec<i64>>(0) == before_parent_checks,
                    "rejected parent format changed stored rows");
            }
            // Batch size 1 pipelines the nested parent and its child through separate commits.
            let gateway_with = |filter: &str| -> Result<Gateway> {
                let mut config = crate::Config::new(
                    "http://127.0.0.1:1",
                    "http://127.0.0.1:1",
                    vec!["http://127.0.0.1:1".into()],
                    Duration::from_secs(10),
                    1,
                    1024,
                )?;
                config.bundle_batch_size = 1;
                config.index_filter = crate::index_filter::IndexFilter::parse(filter)?;
                Gateway::new(config)
            };
            // Skipping every leaf keeps nested parents, and the last batch commits empty.
            let filtered = gateway_with(&format!(r#"{{"blockHeight":{{"min":{}}}}}"#, height + 1))?;
            let parents: Vec<_> = locations.iter()
                .filter(|location| locations.iter().any(|child| child.parent_id == location.id))
                .collect();
            let mut filtered_rows = None;
            for _ in 0..2 {
                let kept = persist_bundle(&filtered, &mut store, None, &root_id, bytes.clone().into(),
                    crate::BundleFormat::Json, height as u64, false, false).await?;
                ensure!(kept == parents.len() as u64 && !parents.is_empty(),
                    "filtered pass kept {kept} of {} nested parents", parents.len());
                ensure!(store.bundle_complete(&root_id).await?, "filtered JSON root was not completed");
                ensure!(store.bundle_location(&leaf_id).await?.is_none(), "filtered leaf was indexed");
                let leaf_rows: i64 = client.query_one(
                    "SELECT count(*) FROM public.objects WHERE id=$1", &[&leaf_id],
                ).await?.get(0);
                ensure!(leaf_rows == 0, "filtered leaf metadata was written");
                for parent in &parents {
                    let indexed = store.bundle_location(&parent.id).await?.context("nested parent was not indexed")?;
                    verify_indexed_bundle(bytes.clone().into(), crate::BundleFormat::Json,
                        parent.id.as_slice().try_into()?, &indexed, None).await?;
                }
                let rows: Vec<i64> = client.query_one(counts, &[]).await?.get(0);
                ensure!(*filtered_rows.get_or_insert_with(|| rows.clone()) == rows, "filtered replay changed rows");
            }
            // Completion is final, so a later filter change cannot add skipped items.
            let gateway = gateway_with(r#"{"always":true}"#)?;
            let error = persist_bundle(&gateway, &mut store, None, &root_id, bytes.clone().into(),
                crate::BundleFormat::Json, 0, false, false).await
                .expect_err("completed filtered root acquired skipped items");
            ensure!(format!("{error:#}").contains("completed bundle cannot acquire new occurrences"),
                "unexpected completed-root error: {error:#}");
            ensure!(store.bundle_location(&leaf_id).await?.is_none(), "rejected unfiltered pass indexed the leaf");
            client.execute("DELETE FROM public.bundle_progress WHERE root_key=$1", &[&root_key]).await?;
            // The pipelined pass resolves each next batch's tags on a second connection.
            let mut intern_store = store.reconnect().await?;
            let permits = tokio::sync::Semaphore::new(1);
            let pre_intern = TagPreInterner { store: &mut intern_store, permits: &permits };
            let occurrences = persist_bundle(&gateway, &mut store, Some(pre_intern), &root_id, bytes.clone().into(),
                crate::BundleFormat::Json, 0, false, false).await?;
            ensure!(occurrences == locations.len() as u64 && locations.len() >= 2,
                "pipelined batches reported {occurrences} of {} occurrences", locations.len());
            let indexed = store.bundle_location(&leaf_id).await?.context("JSON child has no indexed location")?;
            let item = verify_indexed_bundle(bytes.clone().into(), crate::BundleFormat::Json, leaf_id.as_slice().try_into()?, &indexed, None).await?;
            ensure!(item.data.read_all(1024).await?.as_ref() == b"JSON to binary nested payload", "indexed JSON child payload differs");
            let written: Vec<i64> = client.query_one(counts, &[]).await?.get(0);
            let placement_lock = client.transaction().await?;
            placement_lock.query_one(
                "SELECT object_key FROM public.canonical_placements WHERE id=$1 FOR UPDATE",
                &[&leaf_id],
            ).await?;
            let replay = tokio::time::timeout(Duration::from_secs(1),
                store.commit_bundle_batch(&root_id, &objects, &locations, true)).await;
            placement_lock.rollback().await?;
            replay.context("unchanged replay waited for a placement write lock")??;
            ensure!(client.query_one(counts, &[]).await?.get::<_, Vec<i64>>(0) == written, "bundle replay added rows");
            ensure!(store.bundle_complete(&root_id).await?, "JSON root was not completed");
            ensure!(store.pending_bundles_after(Some(&cursor), Some((height as u64, height as u64)), false).await?
                .roots.iter().all(|candidate| candidate.0 != root_id), "completed JSON root was rediscovered");
            let mut corrupt = locations.clone();
            corrupt[0].json = false;
            ensure!(store.commit_bundle_batch(&root_id, &objects, &corrupt, true).await.is_err(), "conflicting JSON encoding was accepted");
            ensure!(client.query_one(counts, &[]).await?.get::<_, Vec<i64>>(0) == written, "rejected bundle write changed rows");

            root.id = earlier_root_id.to_vec();
            store.record_objects(std::slice::from_ref(&root)).await?;
            let earlier_key: i64 = client.query_one(
                "SELECT key FROM public.objects WHERE id=$1", &[&&earlier_root_id[..]],
            ).await?.get(0);
            client.execute(
                "INSERT INTO public.block_transactions(block_hash,position,object_key) VALUES($1,$2,$3)",
                &[&hash,&(position-1),&earlier_key],
            ).await?;
            client.execute(
                "INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id)
                 VALUES($1,$2,$3,0,$4)",
                &[&earlier_key,&height,&(position-1),&&earlier_root_id[..]],
            ).await?;
            let mut earlier_locations = locations.clone();
            for location in &mut earlier_locations {
                if location.parent_id == root_id {
                    location.parent_id = earlier_root_id.to_vec();
                }
            }
            store.commit_bundle_batch(&earlier_root_id, &objects, &earlier_locations, true).await?;
            ensure!(store.bundle_location(&leaf_id).await?.context("missing earlier placement")?.root_id == earlier_root_id,
                "new earlier occurrence did not replace the old placement");
            store.commit_bundle_batch(&root_id, &objects, &locations, true).await?;
            ensure!(store.bundle_location(&leaf_id).await?.context("missing replay placement")?.root_id == earlier_root_id,
                "later replay replaced the earlier placement");
            client.execute("DELETE FROM public.canonical_placements WHERE id=$1", &[&leaf_id]).await?;
            store.commit_bundle_batch(&root_id, &objects, &locations, true).await?;
            ensure!(store.bundle_location(&leaf_id).await?.context("missing repaired placement")?.root_id == earlier_root_id,
                "replay repair did not search all existing roots");

            client.execute("DELETE FROM public.canonical_placements WHERE id=$1", &[&leaf_id]).await?;
            let (_, block) = store.block_pair(height as u64).await?.context("missing fixture block")?;
            let timestamp: i64 = client.query_one(
                "SELECT timestamp FROM public.blocks WHERE hash=$1", &[&hash],
            ).await?.get(0);
            let transaction_ids: Vec<Vec<u8>> = client.query(
                "SELECT o.id FROM public.block_transactions bt JOIN public.objects o ON o.key=bt.object_key
                 WHERE bt.block_hash=$1 ORDER BY bt.position", &[&hash],
            ).await?.into_iter().map(|row| row.get(0)).collect();
            store.record_block_metadata(&block, timestamp as u64, &transaction_ids).await?;
            ensure!(store.bundle_location(&leaf_id).await?.context("missing membership repair")?.root_id == earlier_root_id,
                "block membership replay did not restore the earliest placement");
            Ok::<_, anyhow::Error>(())
        }).catch_unwind().await;

        let cleanup = client.transaction().await?;
        let fixture_keys: Vec<i64> = cleanup
            .query(
                "SELECT key FROM public.objects WHERE id=ANY($1::bytea[])",
                &[&ids],
            )
            .await?
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        let new_names: Vec<i64> = cleanup
            .query(
                "SELECT DISTINCT t.name_key FROM unnest($1::bigint[]) k(key)
             CROSS JOIN LATERAL public.read_object_tags(k.key) t WHERE t.name_key>$2",
                &[&fixture_keys, &name_limit],
            )
            .await?
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        let new_values: Vec<i64> = cleanup
            .query(
                "SELECT DISTINCT t.value_key FROM unnest($1::bigint[]) k(key)
             CROSS JOIN LATERAL public.read_object_tags(k.key) t WHERE t.value_key>$2",
                &[&fixture_keys, &value_limit],
            )
            .await?
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        cleanup
            .execute(
                "DELETE FROM public.canonical_placements WHERE object_key=ANY($1::bigint[])",
                &[&fixture_keys],
            )
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.item_locations WHERE root_key=ANY($1::bigint[])",
                &[&fixture_keys],
            )
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.bundle_progress WHERE root_key=ANY($1::bigint[])",
                &[&fixture_keys],
            )
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.block_transactions WHERE object_key=ANY($1::bigint[])",
                &[&fixture_keys],
            )
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.object_tags WHERE object_key=ANY($1::bigint[])",
                &[&fixture_keys],
            )
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.objects WHERE key=ANY($1::bigint[])",
                &[&fixture_keys],
            )
            .await?;
        let new_owners: Vec<_> = owner_ids
            .into_iter()
            .filter(|id| !owners.iter().any(|(old, _)| old == id))
            .collect();
        cleanup.execute(
            "DELETE FROM public.owners o WHERE address=ANY($1::bytea[]) AND NOT EXISTS(SELECT 1 FROM public.objects WHERE owner_address=o.address)",
            &[&new_owners]
        ).await?;
        for (address, key) in owners {
            cleanup
                .execute(
                    "UPDATE public.owners SET public_key=$2 WHERE address=$1",
                    &[&address, &key],
                )
                .await?;
        }
        cleanup.execute("DELETE FROM public.tag_names n WHERE key=ANY($1::bigint[]) AND NOT EXISTS(SELECT 1 FROM public.object_tags p CROSS JOIN LATERAL public.decode_tag_refs(p.refs) t WHERE t.name_key=n.key)", &[&new_names]).await?;
        cleanup.execute("DELETE FROM public.tag_values v WHERE key=ANY($1::bigint[]) AND NOT EXISTS(SELECT 1 FROM public.object_tags p CROSS JOIN LATERAL public.decode_tag_refs(p.refs) t WHERE t.value_key=v.key)", &[&new_values]).await?;
        cleanup.commit().await?;
        ensure!(
            client.query_one(counts, &[]).await?.get::<_, Vec<i64>>(0) == before,
            "JSON fixture cleanup changed existing row counts"
        );
        match outcome {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    #[tokio::test]
    async fn mixed_json_binary_paths_retrieve_decoded_children() -> Result<()> {
        let json = include_bytes!("../tests/fixtures/json-binary-nested.json").to_vec();
        let (wrapped, _) = signed_data_item(
            &json,
            &[(b"Bundle-Format", b"json"), (b"Bundle-Version", b"1.0.0")],
        );
        let binary = encode_bundle(&[&wrapped]);
        let leaf_id =
            crate::decode_fixed::<32>("YqXCTYOMTqoT6Ho8p7CFNATNVTcfOl85oisVImD0lkU", "fixture ID")?;
        let expected = b"JSON to binary nested payload";
        let root_id = [9; 32];
        let mut config = crate::Config::new(
            "http://127.0.0.1:1",
            "http://127.0.0.1:1",
            vec!["http://127.0.0.1:1".into()],
            Duration::from_secs(5),
            1,
            1024 * 1024,
        )?;
        config.max_memory_data_size = 1;
        let gateway = Gateway::new(config)?;
        for (bytes, format, depth) in [
            (json, crate::BundleFormat::Json, 2),
            (binary, crate::BundleFormat::Binary, 3),
        ] {
            let content = crate::tests::spooled_content(&bytes).await;
            let mut traversal = BundleTraversal::new(content.clone(), &root_id, format).await?;
            let mut locations = Vec::new();
            while let Some((_, location)) = traversal.next().await? {
                locations.push(location);
            }
            let last = locations.last().context("missing nested leaf")?;
            assert_eq!(last.id, leaf_id);
            let path = last.path.clone();
            let mut indexed = IndexedBundle {
                root_id: root_id.to_vec(),
                data_size: expected.len() as u128,
                content_type: None,
                locations: locations
                    .into_iter()
                    .filter(|location| path.starts_with(&location.path))
                    .collect(),
            };
            assert_eq!(indexed.locations.len(), depth);
            let item =
                verify_indexed_bundle(content.clone(), format, &leaf_id, &indexed, Some(&gateway))
                    .await?;
            assert_eq!(item.data.read_all(expected.len()).await?.as_ref(), expected);
            assert_eq!(item.body_hash, crate::sha256(&[expected]));
            assert!(!item.data.is_memory());
            indexed.locations.last_mut().unwrap().path[0] += 1;
            assert!(
                verify_indexed_bundle(content, format, &leaf_id, &indexed, None)
                    .await
                    .is_err()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn nested_repeated_occurrences_authenticate_exact_stored_paths() {
        let root_id = [9; 32];
        let payload = vec![0xa5; 128 * 1024 + 17];
        let data = payload.as_slice();
        let (leaf, leaf_id) = signed_data_item(data, &[]);
        let nested_data = encode_bundle(&[&leaf, &leaf]);
        let (nested, nested_id) = signed_data_item(&nested_data, BUNDLE_TAGS);
        let root = encode_bundle(&[&nested, &nested]);
        let root_content = crate::tests::spooled_content(&root).await;
        let mut traversal =
            BundleTraversal::new(root_content.clone(), &root_id, crate::BundleFormat::Binary)
                .await
                .unwrap();
        let mut locations = Vec::new();
        while let Some((_, location)) = traversal.next().await.unwrap() {
            locations.push(location);
        }
        assert_eq!(
            locations
                .iter()
                .map(|location| location.id.as_slice())
                .collect::<Vec<_>>(),
            [nested_id, leaf_id, leaf_id, nested_id, leaf_id, leaf_id]
                .iter()
                .map(|id| id.as_slice())
                .collect::<Vec<_>>()
        );
        let second_parent = 160 + nested.len();
        assert_eq!(
            locations[5].path,
            vec![second_parent as u128, (160 + leaf.len()) as u128]
        );
        let indexed = || IndexedBundle {
            root_id: root_id.to_vec(),
            data_size: data.len() as u128,
            content_type: None,
            locations: vec![locations[3].clone(), locations[5].clone()],
        };
        for content in [root.clone().into(), root_content] {
            let verified = verify_indexed_bundle(
                content,
                crate::BundleFormat::Binary,
                &leaf_id,
                &indexed(),
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                verified.data.read_all(data.len()).await.unwrap().as_ref(),
                data
            );
            assert_eq!(verified.body_hash, crate::sha256(&[data]));
        }
        for field in 0..8 {
            let mut hint = indexed();
            let location = &mut hint.locations[1];
            match field {
                0 => location.item_offset += 1,
                1 => *location.path.last_mut().unwrap() += 1,
                2 => location.path[0] = 0,
                3 => location.data_offset += 1,
                4 => location.item_size += 1,
                5 => location.parent_id[0] ^= 1,
                6 => location.id[0] ^= 1,
                7 => hint.data_size += 1,
                _ => unreachable!(),
            }
            assert!(
                verify_indexed_bundle(
                    root.clone().into(),
                    crate::BundleFormat::Binary,
                    &leaf_id,
                    &hint,
                    None
                )
                .await
                .is_err()
            );
        }
        let mut missing_ancestor = indexed();
        missing_ancestor.locations.remove(0);
        assert!(
            verify_indexed_bundle(
                root.clone().into(),
                crate::BundleFormat::Binary,
                &leaf_id,
                &missing_ancestor,
                None
            )
            .await
            .is_err()
        );
        let mut corrupt_parent = root.clone();
        corrupt_parent[second_parent + 2] ^= 1;
        assert!(
            verify_indexed_bundle(
                corrupt_parent.into(),
                crate::BundleFormat::Binary,
                &leaf_id,
                &indexed(),
                None
            )
            .await
            .is_err()
        );
        let mut corrupt_table = root.clone();
        corrupt_table[96] ^= 1;
        assert!(
            verify_indexed_bundle(
                corrupt_table.into(),
                crate::BundleFormat::Binary,
                &leaf_id,
                &indexed(),
                None
            )
            .await
            .is_err()
        );

        let mut corrupt_leaf = leaf.clone();
        *corrupt_leaf.last_mut().unwrap() ^= 1;
        let repeated = encode_bundle(&[&corrupt_leaf, &leaf]);
        assert_eq!(
            verify_bundle_item(
                repeated.clone().into(),
                crate::BundleFormat::Binary,
                &leaf_id,
                Some((160 + leaf.len()) as u128),
                None,
            )
            .await
            .unwrap()
            .0
            .data
            .read_all(data.len())
            .await
            .unwrap()
            .as_ref(),
            data
        );
        assert!(
            verify_bundle_item(
                repeated.into(),
                crate::BundleFormat::Binary,
                &leaf_id,
                None,
                None
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn valid_prefix_replays_around_a_skipped_signature_failure() {
        let (leaf, _) = signed_data_item(b"resumable", &[]);
        let mut corrupt = leaf.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let mut items = vec![leaf.as_slice(); 256];
        items.push(&corrupt);
        let root = encode_bundle(&items);
        let mut first =
            BundleTraversal::new(root.clone().into(), &[9; 32], crate::BundleFormat::Binary)
                .await
                .unwrap();
        let mut replay = BundleTraversal::new(
            crate::tests::spooled_content(&root).await,
            &[9; 32],
            crate::BundleFormat::Binary,
        )
        .await
        .unwrap();
        for index in 0..256 {
            let original = first.next().await.unwrap().unwrap();
            assert_eq!(original, replay.next().await.unwrap().unwrap());
            assert_eq!(
                original.1.path,
                vec![(32 + 257 * 64 + index * leaf.len()) as u128]
            );
        }
        assert!(first.next().await.unwrap().is_none());
        assert!(replay.next().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn malformed_tail_yields_no_locations() {
        let (leaf, _) = signed_data_item(b"framing", &[]);
        let mut root = encode_bundle(&vec![leaf.as_slice(); 257]);
        root.push(0);
        for content in [
            root.clone().into(),
            crate::tests::spooled_content(&root).await,
        ] {
            let mut traversal =
                BundleTraversal::new(content, &[9; 32], crate::BundleFormat::Binary)
                    .await
                    .unwrap();
            assert!(traversal.next().await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn traversal_accepts_empty_bundles_and_enforces_table_and_depth_bounds() {
        let empty = encode_bundle(&[]);
        assert!(
            BundleTraversal::new(empty.clone().into(), &[9; 32], crate::BundleFormat::Binary)
                .await
                .unwrap()
                .next()
                .await
                .unwrap()
                .is_none()
        );
        for malformed in [
            [empty.as_slice(), &[0]].concat(),
            [&empty[..31], &[1]].concat(),
        ] {
            let mut traversal =
                BundleTraversal::new(malformed.into(), &[9; 32], crate::BundleFormat::Binary)
                    .await
                    .unwrap();
            assert!(traversal.next().await.unwrap().is_none());
        }

        let (leaf, _) = signed_data_item(b"deep", &[]);
        let mut root = encode_bundle(&[&leaf]);
        for _ in 1..MAX_BUNDLE_DEPTH {
            let (parent, _) = signed_data_item(&root, BUNDLE_TAGS);
            root = encode_bundle(&[&parent]);
        }
        let mut traversal =
            BundleTraversal::new(root.clone().into(), &[9; 32], crate::BundleFormat::Binary)
                .await
                .unwrap();
        for _ in 0..MAX_BUNDLE_DEPTH {
            assert!(traversal.next().await.unwrap().is_some());
        }
        assert!(traversal.next().await.unwrap().is_none());
        let (parent, _) = signed_data_item(&root, BUNDLE_TAGS);
        let too_deep = encode_bundle(&[&parent]);
        let mut traversal =
            BundleTraversal::new(too_deep.into(), &[9; 32], crate::BundleFormat::Binary)
                .await
                .unwrap();
        for _ in 1..MAX_BUNDLE_DEPTH {
            traversal.next().await.unwrap().unwrap();
        }
        assert!(traversal.next().await.is_err());
    }
}

async fn read_checkpoint(gateway: &Gateway, height: u64) -> Result<Checkpoint> {
    let entries = gateway
        .trusted_block_index(height, height)
        .await?
        .context("trusted checkpoint is unavailable")?;
    ensure!(
        entries.len() == 1,
        "trusted checkpoint response is incomplete"
    );
    let hash = decode_b64(&entries[0].hash, "checkpoint block hash")?;
    ensure!(hash.len() == 48, "invalid checkpoint block hash length");
    Ok(Checkpoint { height, hash })
}

async fn verify_checkpoint(gateway: &Gateway, checkpoint: &Checkpoint) -> Result<()> {
    ensure!(
        read_checkpoint(gateway, checkpoint.height).await?.hash == checkpoint.hash,
        "trusted node disagrees with the pinned checkpoint"
    );
    Ok(())
}
