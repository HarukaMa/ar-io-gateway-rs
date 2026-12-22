use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{StreamExt, stream};
use reqwest::{
    Client, RequestBuilder, StatusCode, Url,
    header::{ACCEPT_ENCODING, HeaderMap, RANGE},
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::time::timeout;

use super::{now_ms, report::*, scheduler::random_sequence, solana::is_valid_arns_hostname};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const ARNS_TIMEOUT: Duration = Duration::from_secs(30);
const REFERENCE_TTL: Duration = Duration::from_secs(300);
const MIB: usize = 1 << 20;
const NAME_PASS_THRESHOLD: f64 = 0.8;

pub fn client() -> Result<Client> {
    Ok(Client::builder()
        .connect_timeout(Duration::from_secs(4))
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

// The outer deadline includes all reads; individual chunks never reset it.
async fn request(
    builder: RequestBuilder,
    cap: usize,
    prefix_only: bool,
    deadline: Duration,
) -> Result<Response> {
    timeout(deadline, async {
        let mut response = builder
            .timeout(deadline)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let status = response.status();
        let headers = response.headers().clone();
        let mut body = Vec::new();
        if status.is_success() && cap > 0 {
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(reqwest::Error::without_url)?
            {
                let left = cap - body.len();
                ensure!(
                    prefix_only || chunk.len() <= left,
                    "response exceeds byte cap"
                );
                body.extend_from_slice(&chunk[..left.min(chunk.len())]);
                if prefix_only && body.len() == cap {
                    break;
                }
            }
        }
        Ok(Response {
            status,
            headers,
            body,
        })
    })
    .await?
}

fn gateway_url(host: &str, path: &str) -> Result<Url> {
    ensure!(
        !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "invalid gateway hostname"
    );
    let url = Url::parse(&format!("https://{host}/{path}"))?;
    ensure!(url.domain().is_some(), "expected gateway domain");
    Ok(url)
}

fn ownership(expected_wallets: &[String], info: Result<Value>) -> OwnershipAssessment {
    let mut result = OwnershipAssessment {
        expected_wallets: expected_wallets.to_vec(),
        ..Default::default()
    };
    match info {
        Err(e) => result.failure_reason = Some(e.to_string()),
        Ok(info) => {
            result.observed_release = info.get("release").filter(|v| !v.is_null()).map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string())
            });
            result.observed_wallet = ["wallet", "observedWallet"]
                .iter()
                .find_map(|k| info[*k].as_str().filter(|s| !s.is_empty()))
                .map(str::to_owned);
            match &result.observed_wallet {
                Some(wallet) if expected_wallets.contains(wallet) => result.pass = true,
                Some(wallet) => {
                    result.failure_reason = Some(format!(
                        "Wallet mismatch: expected one of {} but found {wallet}",
                        expected_wallets.join(", ")
                    ))
                }
                None => result.failure_reason = Some("No wallet found".into()),
            }
        }
    }
    result
}

pub async fn assess_ownership(
    client: &Client,
    host: &str,
    expected_wallets: &[String],
) -> OwnershipAssessment {
    let info = async {
        let response = request(
            client.get(gateway_url(host, "ar-io/info")?),
            64 * 1024,
            false,
            REQUEST_TIMEOUT,
        )
        .await?;
        ensure!(response.status.is_success(), "HTTP {}", response.status);
        Ok(serde_json::from_slice(&response.body)?)
    }
    .await;
    ownership(expected_wallets, info)
}

#[derive(Clone, Default)]
struct Resolution {
    status: u16,
    id: Option<String>,
    ttl: Option<String>,
    content_type: Option<String>,
    length: Option<u64>,
    digest: Option<String>,
    range_entropy: Option<[u8; 32]>,
}

impl Resolution {
    fn from_response(response: &Response) -> Result<Self> {
        let missing = response.status == StatusCode::NOT_FOUND;
        ensure!(
            missing || response.status.is_success(),
            "HTTP {}",
            response.status
        );
        let header = |key: &str| response.headers.get(key)?.to_str().ok().map(str::to_owned);
        Ok(Self {
            status: response.status.as_u16(),
            id: header("x-arns-resolved-id"),
            ttl: header("x-arns-ttl-seconds"),
            content_type: if missing {
                None
            } else {
                header("content-type")
            },
            length: if missing {
                None
            } else {
                header("content-length").and_then(|s| s.parse().ok())
            },
            digest: None,
            range_entropy: None,
        })
    }
}

async fn arns_request(builder: RequestBuilder, cap: usize, prefix_only: bool) -> Result<Response> {
    for delay_ms in [250, 500] {
        let attempt = builder.try_clone().context("cannot clone ArNS request")?;
        let result = request(attempt, cap, prefix_only, ARNS_TIMEOUT).await;
        let retry = match &result {
            Ok(response) => matches!(response.status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504),
            Err(e) => {
                e.is::<tokio::time::error::Elapsed>()
                    || e.downcast_ref::<reqwest::Error>()
                        .is_some_and(|e| e.is_timeout() || e.is_connect())
            }
        };
        if !retry {
            return result;
        }
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    request(builder, cap, prefix_only, ARNS_TIMEOUT).await
}

async fn resolve(
    client: &Client,
    host: &str,
    name: &str,
    entropy: &[u8; 32],
    reference_length: Option<u64>,
) -> Result<Resolution> {
    ensure!(
        is_valid_arns_hostname(name) && !name.is_empty() && !name.contains('.'),
        "invalid ArNS name"
    );
    let mut url = gateway_url(host, "")?;
    ensure!(
        name.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_')),
        "invalid ArNS label"
    );
    url.set_host(Some(&format!("{name}.{host}")))?;
    let head = arns_request(
        client.head(url.clone()).header(ACCEPT_ENCODING, "identity"),
        0,
        false,
    )
    .await?;
    let mut result = Resolution::from_response(&head)?;
    if result.status == 404 {
        return Ok(result);
    }
    let get = || client.get(url.clone()).header(ACCEPT_ENCODING, "identity");
    let mut hash = Sha256::new();
    let length = reference_length.or(result.length).unwrap_or_default();
    if length > MIB as u64 {
        result.range_entropy = Some(*entropy);
        for r in random_sequence(entropy).take(5) {
            let start = (r * (length - 200) as f64) as u64;
            let end = start.checked_add(199).context("range overflow")?;
            let part = arns_request(
                get().header(RANGE, format!("bytes={start}-{end}")),
                200,
                false,
            )
            .await?;
            if part.status == StatusCode::NOT_FOUND {
                return Ok(result);
            }
            ensure!(
                part.status.is_success() && part.body.len() == 200,
                "invalid ArNS range response"
            );
            hash.update(part.body);
        }
    } else {
        let response = arns_request(get(), MIB, true).await?;
        result = Resolution::from_response(&response)?;
        if result.status == 404 {
            return Ok(result);
        }
        hash.update(response.body);
    }
    result.digest = Some(URL_SAFE_NO_PAD.encode(hash.finalize()));
    Ok(result)
}

fn compare(reference: Resolution, observed: Resolution) -> ArnsNameAssessment {
    let mismatches: Vec<_> = [
        ("resolvedId", reference.id != observed.id),
        ("ttlSeconds", reference.ttl != observed.ttl),
        (
            "contentType",
            reference.content_type != observed.content_type,
        ),
        ("dataHashDigest", reference.digest != observed.digest),
    ]
    .into_iter()
    .filter(|(_, different)| *different)
    .map(|(key, _)| format!("{key} mismatch"))
    .collect();
    ArnsNameAssessment {
        assessed_at: now_ms() as u64 / 1000,
        expected_status_code: Some(reference.status),
        resolved_status_code: Some(observed.status),
        expected_id: reference.id,
        resolved_id: observed.id,
        expected_data_hash: reference.digest,
        resolved_data_hash: observed.digest,
        pass: mismatches.is_empty(),
        failure_reason: (!mismatches.is_empty()).then(|| mismatches.join(", ")),
        timings: None,
    }
}

fn names_pass<'a>(names: impl Iterator<Item = &'a ArnsNameAssessment>) -> bool {
    let (passed, total) = names.fold((0usize, 0usize), |(p, n), a| {
        (p + usize::from(a.pass), n + 1)
    });
    total != 0 && passed as f64 / total as f64 >= NAME_PASS_THRESHOLD
}

fn excluded(host: &str, exclude_fqdns: &[&str]) -> bool {
    exclude_fqdns.iter().any(|h| {
        h.trim_end_matches('.')
            .eq_ignore_ascii_case(host.trim_end_matches('.'))
    })
}

pub struct GatewayAssessor {
    client: Client,
    references: Vec<String>,
    cache: Mutex<HashMap<(String, String), (Instant, Resolution)>>,
    offsets: OffsetAssessor,
}

impl GatewayAssessor {
    pub fn new(
        client: Client,
        references: Vec<String>,
        arweave: Url,
        shared: [u8; 32],
    ) -> Result<Self> {
        for host in &references {
            gateway_url(host, "")?;
        }
        let chain = ChainSource::new(client.clone(), arweave)?;
        Ok(Self {
            client,
            references,
            cache: Mutex::default(),
            offsets: OffsetAssessor { chain, shared },
        })
    }

    async fn reference(
        &self,
        name: &str,
        exclude_fqdns: &[&str],
        entropy: &[u8; 32],
    ) -> Result<Resolution> {
        for host in &self.references {
            if excluded(host, exclude_fqdns) {
                continue;
            }
            let key = (name.to_owned(), host.clone());
            if let Some((_, result)) = self
                .cache
                .lock()
                .unwrap()
                .get(&key)
                // Only whole-body digests are interchangeable across identity seeds.
                .filter(|(at, result)| {
                    at.elapsed() < REFERENCE_TTL
                        && result
                            .range_entropy
                            .as_ref()
                            .is_none_or(|seed| seed == entropy)
                })
            {
                return Ok(result.clone());
            }
            if let Ok(result) = resolve(&self.client, host, name, entropy, None).await {
                if result.status != 404 && (result.id.is_none() || result.ttl.is_none()) {
                    continue;
                }
                let mut cache = self.cache.lock().unwrap();
                if cache.len() >= 256 {
                    cache.retain(|_, (at, _)| at.elapsed() < REFERENCE_TTL);
                }
                if cache.len() < 256 {
                    cache.insert(key, (Instant::now(), result.clone()));
                }
                return Ok(result);
            }
        }
        bail!("No independent reference resolution available")
    }

    async fn names(
        &self,
        host: &str,
        names: &[String],
        entropy: &[u8; 32],
    ) -> BTreeMap<String, ArnsNameAssessment> {
        let valid: Vec<_> = names
            .iter()
            .filter(|n| is_valid_arns_hostname(n))
            .cloned()
            .collect();
        stream::iter(valid)
            .map(|name| async move {
                let assessment: Result<_> = async {
                    let reference = self.reference(&name, &[host], entropy).await?;
                    let observed =
                        resolve(&self.client, host, &name, entropy, reference.length).await?;
                    Ok(compare(reference, observed))
                }
                .await;
                (
                    name,
                    assessment.unwrap_or_else(|e| ArnsNameAssessment {
                        assessed_at: now_ms() as u64 / 1000,
                        failure_reason: Some(e.to_string().chars().take(512).collect()),
                        ..Default::default()
                    }),
                )
            })
            .buffer_unordered(5)
            .collect()
            .await
    }

    pub async fn assess(
        &self,
        host: &str,
        wallets: &[String],
        prescribed: &[String],
        chosen: &[String],
        entropy: &[u8; 32],
    ) -> GatewayAssessment {
        let ownership_assessment = assess_ownership(&self.client, host, wallets).await;
        let (prescribed_names, chosen_names, offsets) = tokio::join!(
            self.names(host, prescribed, entropy),
            self.names(host, chosen, entropy),
            self.offsets.assess(host)
        );
        let arns_assessments = GatewayArnsAssessments {
            pass: names_pass(prescribed_names.values().chain(chosen_names.values())),
            prescribed_names,
            chosen_names,
        };
        let pass = ownership_assessment.pass
            && arns_assessments.pass
            && (offsets.pass || offsets.inconclusive == Some(true));
        GatewayAssessment {
            ownership_assessment,
            arns_assessments,
            offset_assessments: Some(offsets),
            pass,
        }
    }
}

fn stable_height(current: u64) -> u64 {
    (current.saturating_sub(18) / 1000 * 1000).max(1)
}

fn plan_offsets(shared: &[u8; 32], host: &str, max: u64) -> Vec<u64> {
    let seed = [shared.as_slice(), host.as_bytes()].concat();
    random_sequence(&seed)
        .take(4)
        .map(|r| (r * max as f64) as u64)
        .collect()
}

#[derive(Deserialize)]
struct Mapping {
    intervals: Vec<Interval>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Interval {
    offset: u64,
    block_height: u64,
}

struct Block {
    size: u64,
    root: String,
}

pub struct ChainSource {
    client: Client,
    url: Url,
    mapping: Mapping,
    search_space: Mutex<Option<(u64, u64)>>,
}

impl ChainSource {
    pub fn new(client: Client, url: Url) -> Result<Self> {
        Ok(Self {
            client,
            url,
            mapping: serde_json::from_str(include_str!("offset-block-mapping.json"))?,
            search_space: Mutex::new(None),
        })
    }

    async fn get(&self, path: &str, cap: usize) -> Result<Vec<u8>> {
        let response = request(
            self.client.get(self.url.join(path)?),
            cap,
            false,
            REQUEST_TIMEOUT,
        )
        .await?;
        ensure!(
            response.status.is_success(),
            "Arweave HTTP {}",
            response.status
        );
        Ok(response.body)
    }

    async fn block(&self, height: u64) -> Result<Block> {
        let bytes = self
            .get(&format!("/block_index2/{height}/{height}"), 99)
            .await?;
        let [entry]: [_; 1] = crate::decode_block_index(&bytes)?
            .try_into()
            .ok()
            .context("expected one trusted block index entry")?;
        Ok(Block {
            size: entry.weave_size.try_into().context("invalid weave size")?,
            root: entry.tx_root,
        })
    }

    async fn search_space(&self) -> Result<(u64, u64)> {
        if let Some(value) = *self.search_space.lock().unwrap() {
            return Ok(value);
        }
        let bytes = self.get("/height", 64).await?;
        let height = stable_height(std::str::from_utf8(&bytes)?.trim().parse()?);
        let size = self.block(height).await?.size;
        ensure!(size > 0, "empty Arweave search space");
        // Only publish successful results. A stalled peer must not block other callers.
        Ok(*self
            .search_space
            .lock()
            .unwrap()
            .get_or_insert((height, size)))
    }

    async fn geometry(&self, offset: u64, max_height: u64) -> Result<crate::BlockGeometry> {
        let intervals = &self.mapping.intervals;
        let index = intervals.partition_point(|entry| entry.offset <= offset);
        let mut low = intervals[index - 1].block_height;
        let mut high = intervals
            .get(index)
            .map_or(max_height, |entry| entry.block_height.min(max_height));
        ensure!(low <= high, "offset outside mapping");
        while low < high {
            let mid = low + (high - low) / 2;
            if self.block(mid).await?.size >= offset {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        let block = self.block(low).await?;
        let prev = if low == 0 {
            0
        } else {
            self.block(low - 1).await?.size
        };
        // Mapping is a search hint only. Require both trusted bounds before grading.
        ensure!(prev < offset && offset <= block.size, "unanchored offset");
        Ok(crate::BlockGeometry {
            tx_root: crate::decode_fixed(&block.root, "block tx_root")?,
            block_weave_size: block.size.into(),
            previous_weave_size: prev.into(),
        })
    }
}

pub struct OffsetAssessor {
    chain: ChainSource,
    shared: [u8; 32],
}

impl OffsetAssessor {
    async fn probe(
        &self,
        host: &str,
        offset: u64,
        height: u64,
    ) -> Result<(), (OffsetFailureCategory, String)> {
        use OffsetFailureCategory::*;
        let url =
            gateway_url(host, &format!("chunk/{offset}")).map_err(|e| (Network, e.to_string()))?;
        let response = request(
            self.chain.client.get(url),
            MIB,
            false,
            Duration::from_secs(7),
        )
        .await
        .map_err(|e| {
            let category = if e.is::<tokio::time::error::Elapsed>()
                || e.downcast_ref::<reqwest::Error>()
                    .is_some_and(reqwest::Error::is_timeout)
            {
                Timeout
            } else if e.is::<reqwest::Error>() {
                Network
            } else {
                InvalidChunk
            };
            (category, e.to_string())
        })?;
        if !response.status.is_success() {
            return Err((HttpStatus, format!("HTTP {}", response.status)));
        }
        let chunk: crate::Chunk = serde_json::from_slice(&response.body)
            .map_err(|_| (InvalidChunk, "Invalid chunk response".into()))?;
        if chunk.chunk.is_empty() || chunk.tx_path.is_empty() || chunk.data_path.is_empty() {
            return Err((InvalidChunk, "Missing chunk or Merkle proof".into()));
        }
        if !matches!(chunk.packing, crate::packing::Packing::Unpacked) {
            return Err((Unverifiable, "Packed chunk".into()));
        }
        let geometry = timeout(Duration::from_secs(30), self.chain.geometry(offset, height))
            .await
            .map_err(|_| (Unverifiable, "Chain lookup timed out".into()))?
            .map_err(|e| (Unverifiable, e.to_string()))?;
        crate::verify_chunk_proof(chunk, offset.into(), &geometry, None)
            .map(|_| ())
            .map_err(|e| (BadProof, e.to_string()))
    }

    async fn assess(&self, host: &str) -> GatewayOffsetAssessments {
        let mut result = GatewayOffsetAssessments::default();
        let Ok((height, max)) = self.chain.search_space().await else {
            result.inconclusive = Some(true);
            return result;
        };
        result.planned_offsets = plan_offsets(&self.shared, host, max);
        for &offset in &result.planned_offsets {
            let mut sample = OffsetSamplingAssessment {
                assessed_at: (now_ms() as u64 + 500) / 1000,
                offset,
                ..Default::default()
            };
            match self.probe(host, offset, height).await {
                Ok(()) => {
                    sample.pass = true;
                    result.validated_offset = Some(offset);
                    result.pass = true;
                }
                Err((category, reason)) => {
                    sample.failure_category = Some(category);
                    sample.failure_reason = Some(reason);
                }
            }
            result.assessments.push(sample);
            if result.pass {
                break;
            }
        }
        if result
            .assessments
            .iter()
            .all(|a| a.failure_category == Some(OffsetFailureCategory::Unverifiable))
        {
            result.inconclusive = Some(true);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn arns_accepts_slow_response_on_first_attempt() -> Result<()> {
        use axum::{Router, routing::get};
        use std::sync::Arc;
        use tokio::sync::Notify;

        let started = Arc::new(Notify::new());
        let signal = started.clone();
        let router = Router::new().route(
            "/",
            get(move || {
                let signal = signal.clone();
                async move {
                    signal.notify_one();
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    "ok"
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let probe = arns_request(client()?.get(endpoint), MIB, true);
        tokio::pin!(probe);
        tokio::select! {
            _ = started.notified() => (),
            _ = &mut probe => panic!("expected pending ArNS request"),
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(21)).await;
        tokio::time::resume();
        let response = timeout(Duration::from_secs(2), probe).await??;
        assert_eq!(response.body, b"ok");
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn historical_geometry_needs_only_the_trusted_index() -> Result<()> {
        use axum::{Router, routing::get};
        let router = Router::new()
            .route(
                "/block_index2/0/0",
                get(|| async {
                    let mut entry = vec![7; 48];
                    entry.extend_from_slice(&[0, 1, 42, 0]);
                    entry
                }),
            )
            .route(
                "/block_index2/1/1",
                get(|| async {
                    let mut entry = vec![8; 48];
                    entry.extend_from_slice(&[0, 1, 90, 32]);
                    entry.extend_from_slice(&[9; 32]);
                    entry
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?).parse()?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let chain = ChainSource::new(client()?, endpoint)?;
        let block = chain.geometry(43, 1).await?;
        assert_eq!(block.previous_weave_size, 42);
        assert_eq!(block.block_weave_size, 90);
        assert_eq!(block.tx_root, [9; 32]);
        assert!(chain.geometry(42, 1).await.is_err());
        assert!(chain.geometry(91, 1).await.is_err());
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn arns_retries_transient_status_and_stops_at_missing() -> Result<()> {
        use axum::{Router, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let router = Router::new().route(
            "/",
            get(move || {
                let call = calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    match call {
                        0 => StatusCode::SERVICE_UNAVAILABLE,
                        1 => StatusCode::NOT_FOUND,
                        _ => StatusCode::OK,
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let response = arns_request(client()?.get(endpoint), MIB, true).await?;
        assert_eq!(response.status, StatusCode::NOT_FOUND);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn hung_height_does_not_poison_epoch_or_other_callers() -> Result<()> {
        use axum::{Router, routing::get};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::sync::Notify;

        let started = Arc::new(Notify::new());
        let signal = started.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route(
                "/height",
                get(move || {
                    let calls = calls.clone();
                    let signal = signal.clone();
                    async move {
                        match calls.fetch_add(1, Ordering::Relaxed) {
                            0 => {
                                signal.notify_one();
                                std::future::pending::<String>().await
                            }
                            1 => "9".repeat(65),
                            _ => "2018".into(),
                        }
                    }
                }),
            )
            .route(
                "/block_index2/2000/2000",
                get(|| async {
                    let mut entry = vec![7; 48];
                    entry.extend_from_slice(&[0, 1, 42, 0]);
                    entry
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?).parse()?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let chain = ChainSource::new(client()?, endpoint)?;
        let first = chain.search_space();
        tokio::pin!(first);
        tokio::select! {
            _ = started.notified() => (),
            _ = &mut first => panic!("first height should still be pending"),
        }
        assert!(chain.search_space().await.is_err());
        assert_eq!(chain.search_space().await?, (2000, 42));
        tokio::time::pause();
        tokio::time::advance(REQUEST_TIMEOUT + Duration::from_secs(1)).await;
        assert!(first.await.is_err());
        assert_eq!(chain.search_space().await?, (2000, 42));
        server.abort();
        Ok(())
    }

    #[test]
    fn wallet_must_match_one_operator() {
        let expected = ["one".into(), "two".into()];
        let result = ownership(&expected, Ok(json!({"wallet":"two", "release":86})));
        assert!(result.pass);
        assert_eq!(result.observed_release.as_deref(), Some("86"));
        assert!(ownership(&expected, Ok(json!({"observedWallet":"one"}))).pass);
        assert!(!ownership(&expected, Ok(json!({"wallet":"other"}))).pass);
        assert!(!ownership(&expected, Ok(json!({}))).pass);
    }

    #[test]
    fn independent_reference_and_four_field_vote() {
        assert!(excluded("A.test", &["a.test."]));
        assert!(!excluded("b.test", &["a.test"]));
        assert!(gateway_url("x@example.com", "").is_err());
        let r = Resolution {
            status: 200,
            ..Default::default()
        };
        let good = compare(r.clone(), r.clone());
        let bad = compare(
            r,
            Resolution {
                id: Some("id".into()),
                ttl: Some("1".into()),
                content_type: Some("text/plain".into()),
                digest: Some("hash".into()),
                ..Default::default()
            },
        );
        assert_eq!(
            bad.failure_reason.as_deref(),
            Some(
                "resolvedId mismatch, ttlSeconds mismatch, contentType mismatch, dataHashDigest mismatch"
            )
        );
        assert!(names_pass([&good, &good, &good, &good, &bad].into_iter()));
        assert!(!names_pass([&good, &good, &good, &bad].into_iter()));
        assert!(!names_pass(std::iter::empty()));
    }

    #[test]
    fn offsets_use_stable_floor_and_shared_host_seed() {
        assert_eq!(stable_height(17), 1);
        assert_eq!(stable_height(2017), 1000);
        assert_eq!(stable_height(2018), 2000);
        assert_eq!(
            plan_offsets(&[0; 32], "a.test", 1_000_000),
            [628178, 657202, 30960, 82618]
        );
        let mapping: Mapping =
            serde_json::from_str(include_str!("offset-block-mapping.json")).unwrap();
        assert_eq!(mapping.intervals[0].offset, 0);
        assert!(
            mapping
                .intervals
                .windows(2)
                .all(|w| w[0].offset < w[1].offset)
        );
    }
}
