use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{StreamExt, stream};
use reqwest::{
    Client, RequestBuilder, StatusCode, Url,
    header::{ACCEPT_ENCODING, HeaderMap, RANGE},
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::{
    sync::{OnceCell, Semaphore},
    time::timeout,
};

use super::{
    now_ms,
    report::*,
    scheduler::random_sequence,
    solana::{ARIO_ANT_PROGRAM_ID, ARIO_ARNS_PROGRAM_ID, is_valid_arns_hostname},
};
use crate::{
    Config, Gateway,
    content::Content,
    server::{ArnsResolver, verified_arns_root},
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const ARNS_TIMEOUT: Duration = Duration::from_secs(30);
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
    timings: &mut Timings,
) -> Result<Response> {
    let start = now_ms();
    let clock = Instant::now();
    let mut headers_at = None;
    let result = timeout(deadline, async {
        let mut response = builder
            .timeout(deadline)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        headers_at = Some(clock.elapsed());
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
    .await;
    let elapsed = clock.elapsed();
    let ms = |duration: Duration| duration.as_micros() as f64 / 1000.0;
    *timings = Timings {
        start: Some(start),
        response: headers_at.map(|d| start + d.as_millis() as i64),
        end: Some(start + elapsed.as_millis() as i64),
        // Reqwest exposes response headers, not socket or upload events.
        // This first-byte approximation includes connection setup.
        first_byte: headers_at.map(ms),
        download: headers_at.map(|d| ms(elapsed - d)),
        total: Some(ms(elapsed)),
        ..Default::default()
    };
    result?
}

fn request_cause(error: &anyhow::Error) -> String {
    if error.is::<tokio::time::error::Elapsed>() {
        return "request timed out".into();
    }
    if let Some(e) = error.downcast_ref::<reqwest::Error>() {
        let cause = if e.is_timeout() {
            "request timed out"
        } else if e.is_connect() {
            "connection failed"
        } else if e.is_body() || e.is_decode() {
            "response body read failed"
        } else {
            "request failed"
        };
        return cause.into();
    }
    error.to_string()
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
    let mut timings = Timings::default();
    let info = async {
        let response = request(
            client.get(gateway_url(host, "ar-io/info")?),
            64 * 1024,
            false,
            REQUEST_TIMEOUT,
            &mut timings,
        )
        .await?;
        ensure!(response.status.is_success(), "HTTP {}", response.status);
        serde_json::from_slice(&response.body).context("invalid gateway info JSON")
    }
    .await;
    let mut assessment = ownership(
        expected_wallets,
        info.map_err(|e| anyhow::anyhow!("observed GET /ar-io/info: {}", request_cause(&e))),
    );
    assessment.timings = timings.start.map(|_| timings);
    assessment
}

#[derive(Clone, Default)]
struct Resolution {
    status: u16,
    id: Option<String>,
    ttl: Option<String>,
    content_type: Option<String>,
    length: Option<u64>,
    digest: Option<String>,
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
        })
    }
}

async fn arns_request(
    builder: RequestBuilder,
    cap: usize,
    prefix_only: bool,
    timings: &mut Timings,
) -> Result<Response> {
    for (attempt, delay_ms) in [250, 500, 0].into_iter().enumerate() {
        let builder = builder.try_clone().context("cannot clone ArNS request")?;
        let result = request(builder, cap, prefix_only, ARNS_TIMEOUT, timings).await;
        timings.attempts = (attempt > 0).then_some(attempt as u8 + 1);
        let retry = match &result {
            Ok(response) => matches!(response.status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504),
            Err(e) => {
                e.is::<tokio::time::error::Elapsed>()
                    || e.downcast_ref::<reqwest::Error>()
                        .is_some_and(|e| e.is_timeout() || e.is_connect())
            }
        };
        if !retry || delay_ms == 0 {
            return result;
        }
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    unreachable!()
}

#[derive(Default)]
struct ArnsProbe {
    stage: String,
    status: Option<u16>,
    timings: Timings,
}

impl ArnsProbe {
    fn into_timings(mut self) -> Option<Timings> {
        self.timings.start?;
        self.timings.stage = Some(self.stage);
        Some(self.timings)
    }

    fn failure(&self, side: &str, error: &anyhow::Error) -> String {
        let stage = if self.stage.is_empty() {
            "setup"
        } else {
            &self.stage
        };
        format!("{side} {stage}: {}", request_cause(error))
    }
}

async fn resolve(
    client: &Client,
    host: &str,
    name: &str,
    entropy: &[u8; 32],
    reference_length: Option<u64>,
    probe: &mut ArnsProbe,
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
    resolve_url(client, url, entropy, reference_length, probe).await
}

fn sample_offsets(entropy: &[u8; 32], length: u64) -> impl Iterator<Item = u64> {
    random_sequence(entropy)
        .take(5)
        .map(move |r| (r * (length - 200) as f64) as u64)
}

async fn resolve_url(
    client: &Client,
    url: Url,
    entropy: &[u8; 32],
    reference_length: Option<u64>,
    probe: &mut ArnsProbe,
) -> Result<Resolution> {
    probe.stage = "HEAD".into();
    let head = arns_request(
        client.head(url.clone()).header(ACCEPT_ENCODING, "identity"),
        0,
        false,
        &mut probe.timings,
    )
    .await?;
    probe.status = Some(head.status.as_u16());
    let mut result = Resolution::from_response(&head)?;
    if result.status == 404 {
        return Ok(result);
    }
    let get = || client.get(url.clone()).header(ACCEPT_ENCODING, "identity");
    let mut hash = Sha256::new();
    let length = reference_length.or(result.length).unwrap_or_default();
    if length > MIB as u64 {
        // Node uses HEAD timings when the digest comes from ranges.
        let head_probe = std::mem::take(probe);
        for (index, start) in sample_offsets(entropy, length).enumerate() {
            probe.stage = format!("GET range {}", index + 1);
            probe.status = None;
            let end = start.checked_add(199).context("range overflow")?;
            let part = arns_request(
                get().header(RANGE, format!("bytes={start}-{end}")),
                200,
                false,
                &mut probe.timings,
            )
            .await?;
            probe.status = Some(part.status.as_u16());
            if part.status == StatusCode::NOT_FOUND {
                *probe = head_probe;
                probe.stage = format!("HEAD (GET range {}: HTTP 404)", index + 1);
                return Ok(result);
            }
            ensure!(part.status.is_success(), "HTTP {}", part.status);
            ensure!(
                part.body.len() == 200,
                "expected 200 bytes, received {}",
                part.body.len()
            );
            hash.update(part.body);
        }
        *probe = head_probe;
    } else {
        probe.stage = "GET".into();
        probe.status = None;
        let response = arns_request(get(), MIB, true, &mut probe.timings).await?;
        probe.status = Some(response.status.as_u16());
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
        ..Default::default()
    }
}

fn names_pass<'a>(names: impl Iterator<Item = &'a ArnsNameAssessment>) -> Option<bool> {
    let (passed, total) = names
        .filter(|a| a.inconclusive != Some(true))
        .fold((0usize, 0usize), |(p, n), a| {
            (p + usize::from(a.pass), n + 1)
        });
    (total != 0).then(|| passed as f64 / total as f64 >= NAME_PASS_THRESHOLD)
}

fn reference_gateway(arweave: &Url) -> Result<Gateway> {
    let mut config = Config::retrieval_from_env(arweave.as_str())?;
    if let Ok(url) = std::env::var("ARWEAVE_GRAPHQL_URL") {
        let endpoint = Url::parse(&url)?.join("/graphql")?.to_string();
        if !config.graphql_sources.contains(&endpoint)
            && config.graphql_sources.len() < crate::MAX_GRAPHQL_SOURCES
        {
            config.graphql_sources.push(endpoint);
        }
    }
    config.cache_max_entries = 256;
    config.cache_max_bytes = 64 * MIB;
    config.max_memory_data_size = config.max_memory_data_size.min(8 * MIB);
    config.max_spool_bytes = config.max_spool_bytes.min(512 * MIB);
    config.retrieval_timeout = ARNS_TIMEOUT;
    Gateway::new(config)
}

async fn verified_digest(bytes: &Content, entropy: &[u8; 32]) -> Result<String> {
    let mut hash = Sha256::new();
    if bytes.len() > MIB {
        for start in sample_offsets(entropy, bytes.len() as u64) {
            hash.update(bytes.read_at(start as usize, 200).await?);
        }
    } else {
        hash.update(bytes.read_all(MIB).await?);
    }
    Ok(URL_SAFE_NO_PAD.encode(hash.finalize()))
}

type DigestKey = (String, Option<[u8; 32]>);

pub struct GatewayAssessor {
    client: Client,
    resolver: ArnsResolver,
    gateway: Gateway,
    permits: Semaphore,
    digests: Mutex<HashMap<DigestKey, Arc<OnceCell<String>>>>,
    offsets: OffsetAssessor,
}

impl GatewayAssessor {
    pub fn new(client: Client, rpc: &Url, arweave: Url, shared: [u8; 32]) -> Result<Self> {
        let gateway = reference_gateway(&arweave)
            .map_err(|_| anyhow::anyhow!("invalid Arweave reference configuration"))?;
        let resolver = ArnsResolver::new(
            rpc.as_str(),
            &ARIO_ARNS_PROGRAM_ID.to_string(),
            &ARIO_ANT_PROGRAM_ID.to_string(),
        )?;
        let chain = ChainSource::new(client.clone(), arweave)?;
        Ok(Self {
            client,
            resolver,
            gateway,
            permits: Semaphore::new(8),
            digests: Mutex::default(),
            offsets: OffsetAssessor { chain, shared },
        })
    }

    async fn reference(&self, name: &str, entropy: &[u8; 32]) -> Result<Resolution, &'static str> {
        timeout(ARNS_TIMEOUT, async {
            let _permit = self.permits.acquire().await.unwrap();
            let record = self
                .resolver
                .resolve(&self.gateway, name.to_owned())
                .await
                .map_err(|_| "Solana ArNS/ANT resolution failed")?
                .ok_or("name or ANT record not found")?;
            // Gateway coalesces retrievals and rechecks canonical anchors even on cache hits.
            let data = Box::pin(verified_arns_root(&self.gateway, &record.resolved_id))
                .await
                .map_err(|_| "verified Arweave content or manifest target unavailable")?;
            let digest = self
                .digest(&data.id, &data.bytes, entropy)
                .await
                .map_err(|_| "verified content read failed")?;
            Ok(Resolution {
                status: 200,
                id: Some(record.resolved_id.clone()),
                ttl: Some(record.ttl.to_string()),
                content_type: Some(crate::response_content_type(data.content_type)),
                length: Some(data.content_length as u64),
                digest: Some(digest),
            })
        })
        .await
        .map_err(|_| "on-chain lookup timed out")?
    }

    async fn digest(&self, id: &str, bytes: &Content, entropy: &[u8; 32]) -> Result<String> {
        // Only immutable body hashes are shared across names and TTL changes.
        let key = (id.to_owned(), (bytes.len() > MIB).then_some(*entropy));
        let cell = {
            let mut cache = self.digests.lock().unwrap();
            if cache.len() >= 256 && !cache.contains_key(&key) {
                cache.retain(|_, cell| Arc::strong_count(cell) > 1);
            }
            cache.entry(key).or_default().clone()
        };
        cell.get_or_try_init(|| verified_digest(bytes, entropy))
            .await
            .cloned()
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
                let mut observed_probe = ArnsProbe::default();
                let mut assessment = match self.reference(&name, entropy).await {
                    Err(reason) => ArnsNameAssessment {
                        assessed_at: now_ms() as u64 / 1000,
                        inconclusive: Some(true),
                        failure_reason: Some(format!("reference unavailable: {reason}")),
                        ..Default::default()
                    },
                    Ok(reference) => match resolve(
                        &self.client,
                        host,
                        &name,
                        entropy,
                        reference.length,
                        &mut observed_probe,
                    )
                    .await
                    {
                        Ok(observed) => compare(reference, observed),
                        Err(error) => ArnsNameAssessment {
                            assessed_at: now_ms() as u64 / 1000,
                            expected_status_code: Some(reference.status),
                            expected_id: reference.id,
                            expected_data_hash: reference.digest,
                            resolved_status_code: observed_probe.status,
                            failure_reason: Some(observed_probe.failure("observed", &error)),
                            ..Default::default()
                        },
                    },
                };
                assessment.timings = observed_probe.into_timings();
                (name, assessment)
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
        let verdict = names_pass(prescribed_names.values().chain(chosen_names.values()));
        let arns_assessments = GatewayArnsAssessments {
            pass: verdict == Some(true),
            inconclusive: verdict.is_none().then_some(true),
            prescribed_names,
            chosen_names,
        };
        let pass = ownership_assessment.pass
            && verdict != Some(false)
            && (offsets.pass || offsets.inconclusive == Some(true));
        GatewayAssessment {
            ownership_assessment,
            arns_assessments,
            offset_assessments: Some(offsets),
            rounds: Vec::new(),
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
            &mut Timings::default(),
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
        timings: &mut Timings,
    ) -> Result<(), (OffsetFailureCategory, String)> {
        use OffsetFailureCategory::*;
        let url =
            gateway_url(host, &format!("chunk/{offset}")).map_err(|e| (Network, e.to_string()))?;
        let response = request(
            self.chain.client.get(url),
            MIB,
            false,
            Duration::from_secs(7),
            timings,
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
            (
                category,
                format!("observed GET chunk: {}", request_cause(&e)),
            )
        })?;
        if !response.status.is_success() {
            return Err((
                HttpStatus,
                format!("observed GET chunk: HTTP {}", response.status),
            ));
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
            .map_err(|e| {
                (
                    Unverifiable,
                    format!("reference chain: {}", request_cause(&e)),
                )
            })?;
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
            let mut timings = Timings::default();
            match self.probe(host, offset, height, &mut timings).await {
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
            sample.timings = timings.start.map(|_| timings);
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
    async fn arns_timings_follow_selected_response_and_failed_stage() -> Result<()> {
        use axum::{Router, routing::get};
        let router = Router::new()
            .route("/", get(|| async { vec![0u8; 200] }))
            .route("/short", get(|| async { "short" }))
            .route("/missing", get(|| async { StatusCode::NOT_FOUND }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = Url::parse(&format!("http://{}/", listener.local_addr()?))?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let client = client()?;
        let large = Some(MIB as u64 + 1);
        for (path, length, stage) in [
            ("/", None, "GET"),
            ("/", large, "HEAD"),
            ("/missing", None, "HEAD"),
        ] {
            let mut probe = ArnsProbe::default();
            resolve_url(&client, endpoint.join(path)?, &[0; 32], length, &mut probe).await?;
            let timings = probe.into_timings().unwrap();
            assert_eq!(timings.stage.as_deref(), Some(stage));
            assert!(timings.start.unwrap() <= timings.response.unwrap());
            assert!(timings.response.unwrap() <= timings.end.unwrap());
            assert!(
                (timings.first_byte.unwrap() + timings.download.unwrap() - timings.total.unwrap())
                    .abs()
                    < 0.002
            );
            let json = serde_json::to_value(timings)?;
            for key in ["wait", "dns", "tcp", "tls", "request"] {
                assert!(json.get(key).is_none());
            }
        }
        let mut probe = ArnsProbe::default();
        let error = resolve_url(
            &client,
            endpoint.join("/short?token=secret")?,
            &[0; 32],
            large,
            &mut probe,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(
            probe.failure("reference", &error),
            "reference GET range 1: expected 200 bytes, received 5"
        );
        assert!(probe.timings.total.is_some());
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn failed_send_has_elapsed_time_without_response_or_url() -> Result<()> {
        let mut probe = ArnsProbe {
            stage: "HEAD".into(),
            ..Default::default()
        };
        let builder = client()?.head("ftp://user:pass@example.invalid/private?token=secret");
        let error = arns_request(builder, 0, false, &mut probe.timings)
            .await
            .err()
            .unwrap();
        assert_eq!(
            probe.failure("observed", &error),
            "observed HEAD: request failed"
        );
        assert!(probe.timings.total.is_some());
        assert_eq!(probe.timings.response, None);
        assert_eq!(probe.timings.first_byte, None);
        assert_eq!(probe.timings.download, None);
        Ok(())
    }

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
        let mut timings = Timings::default();
        let probe = arns_request(client()?.get(endpoint), MIB, true, &mut timings);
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
        let mut timings = Timings::default();
        let response = arns_request(client()?.get(endpoint), MIB, true, &mut timings).await?;
        assert_eq!(timings.attempts, Some(2));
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

    #[tokio::test]
    async fn self_observation_uses_live_ant_ttl_and_verified_bytes() -> Result<()> {
        use super::super::solana::{ARNS_RECORD, arns_record_pda, pda};
        use axum::{Json, Router, routing::post};
        use base64::engine::general_purpose::STANDARD;
        use std::sync::atomic::{AtomicU32, Ordering};

        let id = URL_SAFE_NO_PAD.encode([7; 32]);
        let mint = [3; 32];
        let hash = Sha256::digest(b"self").into();
        let (name_address, name_bump) = arns_record_pda(&ARIO_ARNS_PROGRAM_ID, &hash)?;
        let (ant_address, ant_bump) = pda(
            &ARIO_ANT_PROGRAM_ID,
            &[b"ant_record", &mint, &Sha256::digest(b"@")],
        )?;
        let mut name = ARNS_RECORD.to_vec();
        name.extend(hash);
        name.extend([0; 32]);
        name.extend(mint);
        name.push(1);
        name.extend([0; 19]);
        name.extend([name_bump, 4, 0, 0, 0]);
        name.extend(b"self");
        name.extend([1, 0, 0]);
        let mut ant = vec![225, 94, 70, 240, 82, 45, 135, 81];
        ant.extend(mint);
        ant.extend([1, 0, 0, 0, b'@', 43, 0, 0, 0]);
        ant.extend(id.as_bytes());
        ant.push(0);
        let ttl = Arc::new(AtomicU32::new(0));
        let current = ttl.clone();
        let rpc = Router::new().route("/", post(move |Json(req): Json<Value>| {
            let account = |data: &[u8], owner: String| json!({
                "owner":owner, "executable":false, "space":data.len(), "data":[STANDARD.encode(data), "base64"]
            });
            let value = if req["params"][0] == name_address.to_string() {
                account(&name, ARIO_ARNS_PROGRAM_ID.to_string())
            } else if req["params"][0] == ant_address.to_string() {
                let mut data = ant.clone();
                data.extend(current.load(Ordering::Relaxed).to_le_bytes());
                data.extend([0; 34]);
                data.extend([ant_bump, 1, 0, 0]);
                account(&data, ARIO_ANT_PROGRAM_ID.to_string())
            } else {
                Value::Null
            };
            async move { Json(json!({"jsonrpc":"2.0", "id":1, "result":{"value":value}})) }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = Url::parse(&format!("http://{}/?token=secret", listener.local_addr()?))?;
        let server = tokio::spawn(async move { axum::serve(listener, rpc).await });
        let assessor = GatewayAssessor::new(client()?, &endpoint, endpoint.clone(), [0; 32])?;
        let mut data = crate::VerifiedData {
            bytes: b"hello".to_vec().into(),
            content_length: 5,
            content_type: "text/plain".into(),
            content_encoding: None,
            id: id.clone(),
            block_height: 1,
            block_hash: None,
            stable_anchor: false,
            cache_hit: false,
            etag: String::new(),
            sha256: String::new(),
            indexing_root: None,
        };
        assessor
            .gateway
            .cache
            .lock()
            .unwrap()
            .insert(data.clone(), 1, MIB);
        let failed = assessor
            .names("self.test", &["self".into()], &[0; 32])
            .await;
        assert_eq!(failed["self"].inconclusive, Some(true));
        assert_eq!(
            failed["self"].failure_reason.as_deref(),
            Some("reference unavailable: verified Arweave content or manifest target unavailable")
        );
        assert!(assessor.digests.lock().unwrap().is_empty());
        data.stable_anchor = true;
        assessor.gateway.cache.lock().unwrap().insert(data, 1, MIB);
        let first = assessor.reference("self", &[0; 32]).await.unwrap();
        assert_eq!(first.id, Some(id));
        assert_eq!(first.ttl.as_deref(), Some("0"));
        assert_eq!(
            first.content_type.as_deref(),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            first.digest,
            Some(URL_SAFE_NO_PAD.encode(Sha256::digest(b"hello")))
        );
        ttl.store(42, Ordering::Relaxed);
        let next = assessor.reference("self", &[1; 32]).await.unwrap();
        assert_eq!(next.ttl.as_deref(), Some("42"));
        assert_eq!(assessor.digests.lock().unwrap().len(), 1);
        assert_eq!(
            compare(next, first).failure_reason.as_deref(),
            Some("ttlSeconds mismatch")
        );
        let names = assessor
            .names("self.test", &["missing".into()], &[0; 32])
            .await;
        let missing = &names["missing"];
        assert_eq!(missing.inconclusive, Some(true));
        assert_eq!(
            missing.failure_reason.as_deref(),
            Some("reference unavailable: name or ANT record not found")
        );
        assert!(missing.timings.is_none());
        server.abort();
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn reference_deadline_includes_waiting_for_capacity() -> Result<()> {
        let url = Url::parse("http://127.0.0.1:1")?;
        let assessor = GatewayAssessor::new(client()?, &url, url.clone(), [0; 32])?;
        let _all = assessor
            .permits
            .acquire_many(assessor.permits.available_permits() as u32)
            .await?;
        let start = tokio::time::Instant::now();
        let result = assessor.reference("example", &[0; 32]).await;
        assert_eq!(result.err(), Some("on-chain lookup timed out"));
        assert_eq!(start.elapsed(), ARNS_TIMEOUT);
        Ok(())
    }

    #[tokio::test]
    async fn whole_body_boundary_and_entropy_specific_ranges_match_http() -> Result<()> {
        use axum::{Router, routing::get};
        let bytes: Vec<_> = (0..=MIB).map(|n| (n % 251) as u8).collect();
        let data = Content::from(bytes.clone());
        let small = data.slice(0..MIB)?;
        assert_eq!(
            verified_digest(&small, &[0; 32]).await?,
            URL_SAFE_NO_PAD.encode(Sha256::digest(&bytes[..MIB]))
        );
        let router = Router::new().route(
            "/",
            get(move |headers: HeaderMap| {
                let range = headers.get(RANGE).map(|header| {
                    let (start, end) = header
                        .to_str()
                        .unwrap()
                        .strip_prefix("bytes=")
                        .unwrap()
                        .split_once('-')
                        .unwrap();
                    bytes[start.parse::<usize>().unwrap()..=end.parse::<usize>().unwrap()].to_vec()
                });
                async move { range.unwrap_or_default() }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = Url::parse(&format!("http://{}", listener.local_addr()?))?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let assessor = GatewayAssessor::new(client()?, &url, url.clone(), [0; 32])?;
        for entropy in [[0; 32], [1; 32]] {
            let observed = resolve_url(
                &assessor.client,
                url.clone(),
                &entropy,
                Some(data.len() as u64),
                &mut ArnsProbe::default(),
            )
            .await?;
            assert_eq!(
                observed.digest,
                Some(assessor.digest("id", &data, &entropy).await?)
            );
        }
        assert_eq!(assessor.digests.lock().unwrap().len(), 2);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn large_reference_reads_only_sampled_chunks_and_caches_root() -> Result<()> {
        use axum::{Router, response::IntoResponse};
        use std::{
            collections::BTreeSet,
            sync::{
                Mutex as StdMutex,
                atomic::{AtomicUsize, Ordering},
            },
        };

        let chunk_size = crate::MAX_CHUNK_SIZE as usize;
        let data: Vec<u8> = (0..(16 * chunk_size + 17))
            .map(|n| (n % 251) as u8)
            .collect();
        let (fixture, id, _, server, _) = crate::tests::retrieval_fixture(&data, &[], None).await;
        let _server = tokio_util::task::AbortOnDropHandle::new(server);
        let source = fixture.config.trusted_node_url.clone();
        let client = fixture.client.clone();
        let total_requests = Arc::new(AtomicUsize::new(0));
        let chunk_offsets = Arc::new(StdMutex::new(Vec::new()));
        let total = Arc::clone(&total_requests);
        let chunks = Arc::clone(&chunk_offsets);
        let app = Router::new().fallback(move |uri: axum::http::Uri| {
            let client = client.clone();
            let url = crate::endpoint(&source, uri.path().trim_start_matches('/'));
            let total = Arc::clone(&total);
            let chunks = Arc::clone(&chunks);
            async move {
                total.fetch_add(1, Ordering::SeqCst);
                if let Some(offset) = uri
                    .path()
                    .strip_prefix("/chunk/")
                    .and_then(|value| value.parse::<usize>().ok())
                {
                    chunks.lock().unwrap().push(offset - 1);
                }
                let response = client.get(url).send().await.unwrap();
                let status = response.status();
                let body = response.bytes().await.unwrap();
                (status, body).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let _proxy = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let mut config = fixture.config.clone();
        config.max_data_size = data.len();
        config.trusted_node_url = url.clone();
        config.archive_url = url.clone();
        config.chunk_sources = vec![url.clone()];
        config.graphql_sources = vec![format!("{url}/graphql")];
        let gateway = Gateway::new(config)?;

        let root = crate::server::verified_arns_root(&gateway, &id).await?;
        assert_eq!(root.id, id);
        assert_eq!(root.content_length, data.len());
        assert!(root.bytes.is_stream());
        assert!(chunk_offsets.lock().unwrap().is_empty());
        let authenticated = total_requests.load(Ordering::SeqCst);
        assert!(authenticated > 0);

        let cached = crate::server::verified_arns_root(&gateway, &id).await?;
        assert!(cached.bytes.is_stream());
        assert_eq!(total_requests.load(Ordering::SeqCst), authenticated);
        assert!(chunk_offsets.lock().unwrap().is_empty());

        let entropy = [7u8; 32];
        let starts: Vec<_> = sample_offsets(&entropy, data.len() as u64).collect();
        assert_eq!(starts.len(), 5);
        let mut expected = Sha256::new();
        let mut expected_chunks = BTreeSet::new();
        for start in &starts {
            let start = *start as usize;
            let end = start + 200;
            expected.update(&data[start..end]);
            for chunk in start / chunk_size..=(end - 1) / chunk_size {
                expected_chunks.insert(chunk);
            }
        }
        let before_digest = total_requests.load(Ordering::SeqCst);
        let digest = verified_digest(&root.bytes, &entropy).await?;
        assert_eq!(digest, URL_SAFE_NO_PAD.encode(expected.finalize()));
        let recorded = chunk_offsets.lock().unwrap().clone();
        assert_eq!(
            total_requests.load(Ordering::SeqCst) - before_digest,
            recorded.len()
        );
        let recorded_chunks: BTreeSet<_> =
            recorded.iter().map(|offset| offset / chunk_size).collect();
        assert_eq!(recorded_chunks, expected_chunks);
        assert!(expected_chunks.len() < data.len().div_ceil(chunk_size));
        Ok(())
    }

    #[tokio::test]
    async fn corrupt_sampled_chunk_proof_fails_closed() -> Result<()> {
        use std::sync::atomic::Ordering;

        let chunk_size = crate::MAX_CHUNK_SIZE as usize;
        let data: Vec<u8> = (0..(4 * chunk_size + 19))
            .map(|n| (n % 251) as u8)
            .collect();
        let (fixture, id, corrupt, server, _) =
            crate::tests::retrieval_fixture(&data, &[], None).await;
        let _server = tokio_util::task::AbortOnDropHandle::new(server);
        let mut config = fixture.config.clone();
        config.max_data_size = data.len();
        let gateway = Gateway::new(config)?;
        let root = crate::server::verified_arns_root(&gateway, &id).await?;
        assert!(root.bytes.is_stream());
        assert_eq!(root.bytes.len(), data.len());
        corrupt.store(true, Ordering::SeqCst);
        assert!(verified_digest(&root.bytes, &[4u8; 32]).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn small_reference_whole_body_digest_and_manifest_resolution_work() -> Result<()> {
        use std::sync::atomic::Ordering;

        let chunk_size = crate::MAX_CHUNK_SIZE as usize;
        let data: Vec<u8> = (0..(chunk_size + 321)).map(|n| (n % 251) as u8).collect();
        let (fixture, id, _, server, _) = crate::tests::retrieval_fixture(&data, &[], None).await;
        let _server = tokio_util::task::AbortOnDropHandle::new(server);
        let mut config = fixture.config.clone();
        config.max_data_size = data.len();
        let gateway = Gateway::new(config)?;
        let root = crate::server::verified_arns_root(&gateway, &id).await?;
        assert!(root.bytes.is_stream());
        assert_eq!(root.content_length, data.len());
        assert_eq!(
            verified_digest(&root.bytes, &[2u8; 32]).await?,
            URL_SAFE_NO_PAD.encode(Sha256::digest(&data))
        );

        let target = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "manifest": "arweave/paths",
            "version": "0.2.0",
            "index": {"id": target},
            "paths": {}
        }))?;
        let tags: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/x.arweave-manifest+json")];
        let (fixture, id, _, server, requests) =
            crate::tests::retrieval_fixture(&manifest, tags, None).await;
        let _server = tokio_util::task::AbortOnDropHandle::new(server);
        let result = crate::server::verified_arns_root(&fixture, &id).await;
        assert!(result.is_err_and(|error| error.is::<crate::ContentNotFound>()));
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn independent_reference_and_four_field_vote() {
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
        let unavailable = ArnsNameAssessment {
            inconclusive: Some(true),
            ..Default::default()
        };
        assert_eq!(
            names_pass([&good, &good, &good, &good, &bad, &unavailable].into_iter()),
            Some(true)
        );
        assert_eq!(
            names_pass([&good, &good, &good, &bad, &unavailable].into_iter()),
            Some(false)
        );
        assert_eq!(names_pass([&unavailable].into_iter()), None);
        assert_eq!(names_pass(std::iter::empty()), None);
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
