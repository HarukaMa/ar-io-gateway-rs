use std::{
    env, fs,
    net::{IpAddr, SocketAddr},
    ops::Range,
    path::Path,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use flate2::{Compression, write::GzEncoder};
use futures_util::future::join_all;
use reqwest::{Client, RequestBuilder, StatusCode, Url};
use rsa::{
    BigUint, Pss, RsaPrivateKey,
    pkcs8::der::zeroize::Zeroizing,
    rand_core::OsRng,
    traits::{PrivateKeyParts, PublicKeyParts},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::time::{sleep, timeout};

use super::report::{ObserverReport, REPORT_FORMAT_VERSION};
use crate::{
    decode_fixed, deep_hash_blob, deep_hash_list, hash_branch, hash_leaf,
    read_response_body_with_limit, sha256,
};

const MAX_CHUNK_SIZE: usize = crate::MAX_CHUNK_SIZE as usize;
const MIN_CHUNK_SIZE: usize = 32 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const PEER_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ArweaveJwk {
    key: RsaPrivateKey,
    owner_base64url: String,
    wallet_address: String,
}

impl ArweaveJwk {
    pub fn from_env() -> Result<Option<Self>> {
        let file_error = match env::var_os("ARWEAVE_UPLOAD_KEY_FILE") {
            Some(path) => match Self::from_file(path) {
                Ok(key) => return Ok(Some(key)),
                Err(error) => Some(error),
            },
            None => None,
        };
        match env::var("ARWEAVE_UPLOAD_JWK") {
            Ok(raw) => {
                if file_error.is_some() {
                    eprintln!("Cannot load ARWEAVE_UPLOAD_KEY_FILE; trying ARWEAVE_UPLOAD_JWK");
                }
                Self::from_json(&Zeroizing::new(raw)).map(Some)
            }
            Err(env::VarError::NotPresent) => match file_error {
                Some(error) => Err(error),
                None => Ok(None),
            },
            Err(_) => Err(anyhow!("Invalid ARWEAVE_UPLOAD_JWK encoding")),
        }
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let raw = Zeroizing::new(
            fs::read_to_string(path).context("Cannot read ARWEAVE_UPLOAD_KEY_FILE")?,
        );
        Self::from_json(&raw)
    }

    pub fn from_json(raw: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Fields<'a> {
            kty: &'a str,
            n: &'a str,
            e: &'a str,
            d: &'a str,
            p: &'a str,
            q: &'a str,
            dp: &'a str,
            dq: &'a str,
            qi: &'a str,
        }
        fn integer(s: &str) -> Result<BigUint> {
            ensure!(s.len() <= 683, "Oversized Arweave JWK integer");
            let bytes = Zeroizing::new(
                B64.decode(s)
                    .map_err(|_| anyhow!("Invalid Arweave JWK integer"))?,
            );
            ensure!(
                bytes.first().is_some_and(|b| *b != 0),
                "Invalid Arweave JWK integer"
            );
            Ok(BigUint::from_bytes_be(&bytes))
        }
        let fields: Fields<'_> =
            serde_json::from_str(raw).map_err(|_| anyhow!("Invalid Arweave JWK JSON"))?;
        ensure!(
            fields.kty == "RSA" && fields.e == "AQAB",
            "Expected RSA JWK with exponent 65537"
        );
        let n = integer(fields.n)?;
        ensure!(n.bits() >= 2048, "Arweave RSA modulus is too small");
        let wallet_address = B64.encode(sha256(&[&n.to_bytes_be()]));
        let mut key = RsaPrivateKey::from_components(
            n,
            integer(fields.e)?,
            integer(fields.d)?,
            vec![integer(fields.p)?, integer(fields.q)?],
        )
        .map_err(|_| anyhow!("Invalid Arweave RSA key"))?;
        key.precompute()
            .map_err(|_| anyhow!("Invalid Arweave RSA factors"))?;
        let qi = Zeroizing::new(
            key.crt_coefficient()
                .context("Invalid Arweave RSA coefficient")?,
        );
        let dp = Zeroizing::new(integer(fields.dp)?);
        let dq = Zeroizing::new(integer(fields.dq)?);
        let supplied_qi = Zeroizing::new(integer(fields.qi)?);
        ensure!(
            key.dp() == Some(&*dp) && key.dq() == Some(&*dq) && *qi == *supplied_qi,
            "Inconsistent Arweave JWK CRT parameters"
        );
        Ok(Self {
            key,
            owner_base64url: fields.n.to_owned(),
            wallet_address,
        })
    }

    pub fn wallet_address(&self) -> &str {
        &self.wallet_address
    }

    pub fn owner_base64url(&self) -> &str {
        &self.owner_base64url
    }
}

fn gzip_report(report: &ObserverReport) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    serde_json::to_writer(&mut encoder, report)?;
    Ok(encoder.finish()?)
}

fn fee_chunks(size: usize) -> usize {
    size.div_ceil(MAX_CHUNK_SIZE)
}

fn fit_report(mut report: ObserverReport) -> Result<(ObserverReport, Vec<u8>)> {
    let gzip = gzip_report(&report)?;
    let chunks = fee_chunks(gzip.len());
    if chunks == 1 {
        return Ok((report, gzip));
    }

    let mut base = report.clone();
    for gateway in base.gateway_assessments.values_mut() {
        gateway.rounds.clear();
        gateway.ownership_assessment.timings = None;
        let arns = &mut gateway.arns_assessments;
        for name in arns
            .prescribed_names
            .values_mut()
            .chain(arns.chosen_names.values_mut())
        {
            name.timings = None;
            name.reference_timings = None;
        }
        if let Some(offsets) = &mut gateway.offset_assessments {
            for offset in &mut offsets.assessments {
                offset.timings = None;
            }
        }
    }
    let base_gzip = gzip_report(&base)?;
    let budget = fee_chunks(base_gzip.len());
    if chunks <= budget {
        return Ok((report, gzip));
    }

    // Prefer the upstream timings over our extra round summaries.
    for gateway in report.gateway_assessments.values_mut() {
        gateway.rounds.clear();
    }
    let timings = gzip_report(&report)?;
    if fee_chunks(timings.len()) <= budget {
        return Ok((report, timings));
    }
    Ok((base, base_gzip))
}

struct Chunk {
    range: Range<usize>,
    path: Vec<u8>,
}

struct ReportData {
    bytes: Vec<u8>,
    root: [u8; 32],
    chunks: Vec<Chunk>,
}

fn note(end: usize) -> [u8; 32] {
    let mut note = [0; 32];
    note[16..].copy_from_slice(&(end as u128).to_be_bytes());
    note
}

fn build_tree(data: &[u8], chunks: &mut [Chunk], depth: usize) -> [u8; 32] {
    if let [chunk] = chunks {
        let hash = sha256(&[&data[chunk.range.clone()]]);
        let end = note(chunk.range.end);
        chunk.path.resize(depth * 96, 0);
        chunk.path.extend_from_slice(&hash);
        chunk.path.extend_from_slice(&end);
        return hash_leaf(&hash, &end);
    }
    // Pair adjacent nodes, promoting the last node unchanged on odd rows.
    let mid = chunks.len().next_power_of_two() / 2;
    let boundary = note(chunks[mid].range.start);
    let (left, right) = chunks.split_at_mut(mid);
    let left = build_tree(data, left, depth + 1);
    let right = build_tree(data, right, depth + 1);
    let branch = [left, right, boundary].concat();
    for chunk in chunks {
        chunk.path[depth * 96..(depth + 1) * 96].copy_from_slice(&branch);
    }
    hash_branch(&left, &right, &boundary)
}

impl ReportData {
    fn new(bytes: Vec<u8>) -> Self {
        let mut chunks = Vec::new();
        let mut start = 0;
        loop {
            let remaining = bytes.len() - start;
            let size = if (MAX_CHUNK_SIZE + 1..MAX_CHUNK_SIZE + MIN_CHUNK_SIZE).contains(&remaining)
            {
                remaining.div_ceil(2)
            } else {
                remaining.min(MAX_CHUNK_SIZE)
            };
            chunks.push(Chunk {
                range: start..start + size,
                path: Vec::new(),
            });
            start += size;
            if remaining < MAX_CHUNK_SIZE {
                break;
            }
        }
        let root = build_tree(&bytes, &mut chunks, 0);
        // Exact multiples commit to an empty leaf, but never upload it.
        if chunks.last().is_some_and(|c| c.range.is_empty()) {
            chunks.pop();
        }
        Self {
            bytes,
            root,
            chunks,
        }
    }

    fn chunk_body(&self, chunk: &Chunk) -> Value {
        json!({
            "data_root": B64.encode(self.root), "data_size": self.bytes.len().to_string(),
            "data_path": B64.encode(&chunk.path), "offset": (chunk.range.end - 1).to_string(),
            "chunk": B64.encode(&self.bytes[chunk.range.clone()]),
        })
    }
}

type Tags = Vec<(&'static str, String)>;

fn report_tags(report: &ObserverReport) -> Tags {
    vec![
        ("App-Name", "AR-IO Observer".into()),
        ("App-Version", "0.0.1".into()),
        ("Content-Type", "application/json".into()),
        ("Content-Encoding", "gzip".into()),
        ("AR-IO-Component", "observer".into()),
        ("AR-IO-Observer-Address", report.observer_address.clone()),
        (
            "AR-IO-Epoch-Start-Height",
            report.epoch_start_height.to_string(),
        ),
        (
            "AR-IO-Epoch-Start-Timestamp",
            report.epoch_start_timestamp.to_string(),
        ),
        ("AR-IO-Epoch-Index", report.epoch_index.to_string()),
        (
            "AR-IO-Observer-Report-Version",
            REPORT_FORMAT_VERSION.to_string(),
        ),
    ]
}

fn sign_transaction(
    wallet: &ArweaveJwk,
    data: &ReportData,
    tags: &Tags,
    anchor: &str,
    reward: &str,
) -> Result<Value> {
    let anchor_bytes = decode_fixed::<48>(anchor, "transaction anchor")?;
    let price = reward.parse::<u128>().context("Invalid Arweave price")?;
    ensure!(
        price > 0 && price.to_string() == reward,
        "Invalid Arweave price"
    );
    let size = data.bytes.len().to_string();
    let hashes: Vec<_> = tags
        .iter()
        .map(|(name, value)| {
            deep_hash_list(&[
                deep_hash_blob(name.as_bytes()),
                deep_hash_blob(value.as_bytes()),
            ])
        })
        .collect();
    // arweave-js omits denomination: the first field is the format, not a currency unit.
    let payload = deep_hash_list(&[
        deep_hash_blob(b"2"),
        deep_hash_blob(&wallet.key.n().to_bytes_be()),
        deep_hash_blob(b""),
        deep_hash_blob(b"0"),
        deep_hash_blob(reward.as_bytes()),
        deep_hash_blob(&anchor_bytes),
        deep_hash_list(&hashes),
        deep_hash_blob(size.as_bytes()),
        deep_hash_blob(&data.root),
    ]);
    let signature = wallet.key.sign_with_rng(
        &mut OsRng,
        Pss::new_blinded_with_salt::<Sha256>(32),
        &sha256(&[&payload]),
    )?;
    let encoded: Vec<_> = tags
        .iter()
        .map(|(name, value)| json!({"name": B64.encode(name), "value": B64.encode(value)}))
        .collect();
    Ok(json!({
        "format": 2, "id": B64.encode(sha256(&[&signature])), "last_tx": anchor,
        "owner": wallet.owner_base64url(), "tags": encoded, "target": "", "quantity": "0",
        "data": if data.chunks.len() == 1 { B64.encode(&data.bytes) } else { String::new() },
        "data_size": size, "data_root": B64.encode(data.root), "reward": reward,
        "signature": B64.encode(signature),
    }))
}

async fn request_body(request: RequestBuilder, limit: usize) -> Result<Vec<u8>> {
    timeout(REQUEST_TIMEOUT, async {
        let response = request.send().await?;
        ensure!(
            response.status().is_success(),
            "Arweave HTTP {}",
            response.status()
        );
        read_response_body_with_limit(response, limit, &AtomicUsize::new(limit), None).await
    })
    .await?
}

async fn submit(request: RequestBuilder, chunk: bool) -> Result<()> {
    let status = timeout(Duration::from_secs(60), request.send())
        .await??
        .status();
    ensure!(
        status.is_success() || (chunk && status == StatusCode::SEE_OTHER),
        "Arweave upload HTTP {status}"
    );
    Ok(())
}

#[derive(Clone, Copy)]
pub struct SeedConfig {
    pub poll_interval: Duration,
    pub deadline: Duration,
    pub peer_count: usize,
}

impl Default for SeedConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(60),
            deadline: Duration::from_secs(2 * 3600),
            peer_count: 5,
        }
    }
}

pub struct ArweaveReportSink {
    client: Client,
    graphql_url: Url,
    upload_url: Url,
    wallet: Arc<ArweaveJwk>,
    seed: Option<SeedConfig>,
}

impl ArweaveReportSink {
    pub fn new(
        graphql_url: Url,
        upload_url: Url,
        wallet: ArweaveJwk,
        seed: Option<SeedConfig>,
    ) -> Result<Self> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self::with_client(
            client,
            graphql_url,
            upload_url,
            wallet,
            seed,
        ))
    }

    pub(super) fn with_client(
        client: Client,
        graphql_url: Url,
        upload_url: Url,
        wallet: ArweaveJwk,
        seed: Option<SeedConfig>,
    ) -> Self {
        Self {
            client,
            graphql_url,
            upload_url,
            wallet: Arc::new(wallet),
            seed,
        }
    }

    async fn existing_tx_id(&self, tags: &Tags) -> Result<Option<String>> {
        let filters: Vec<_> = tags
            .iter()
            .filter(|(name, _)| {
                !matches!(
                    *name,
                    "App-Version" | "Content-Encoding" | "AR-IO-Component"
                )
            })
            .map(|(name, value)| json!({"name":name,"values":[value]}))
            .collect();
        let body = json!({
            "query": "query Report($owners: [String!]!, $tags: [TagFilter!]!) { transactions(sort: HEIGHT_ASC, first: 1, owners: $owners, tags: $tags) { edges { node { id } } } }",
            "variables": {"owners": [self.wallet.wallet_address()], "tags": filters},
        });
        let request = self
            .client
            .post(self.graphql_url.join("/graphql")?)
            .json(&body);
        let reply: Value = serde_json::from_slice(&request_body(request, 64 * 1024).await?)?;
        ensure!(
            reply["errors"].is_null() || reply["errors"] == json!([]),
            "Report lookup returned GraphQL errors"
        );
        let edges = reply["data"]["transactions"]["edges"]
            .as_array()
            .context("Invalid GraphQL report lookup")?;
        let Some(edge) = edges.first() else {
            return Ok(None);
        };
        let id = edge["node"]["id"]
            .as_str()
            .context("Missing GraphQL report ID")?;
        decode_fixed::<32>(id, "report ID")?;
        Ok(Some(id.to_owned()))
    }

    pub async fn save_report(
        &self,
        report: ObserverReport,
        directory: &Path,
    ) -> Result<(ObserverReport, String)> {
        let directory = directory.to_owned();
        let (report, data) = tokio::task::spawn_blocking(move || -> Result<_> {
            let (report, gzip) = fit_report(report)?;
            report.write_to(&directory)?;
            Ok((report, ReportData::new(gzip)))
        })
        .await??;
        let tags = report_tags(&report);
        if let Some(id) = self.existing_tx_id(&tags).await? {
            return Ok((report, id));
        }
        let anchor = self.client.get(self.upload_url.join("/tx_anchor")?);
        let price = self.client.get(
            self.upload_url
                .join(&format!("/price/{}", data.bytes.len()))?,
        );
        let (anchor, reward) =
            tokio::try_join!(request_body(anchor, 256), request_body(price, 128))?;
        let wallet = self.wallet.clone();
        let (transaction, data) = tokio::task::spawn_blocking(move || -> Result<_> {
            let tx = sign_transaction(
                &wallet,
                &data,
                &tags,
                std::str::from_utf8(&anchor)?.trim(),
                std::str::from_utf8(&reward)?.trim(),
            )?;
            Ok((tx, data))
        })
        .await??;
        let id = transaction["id"]
            .as_str()
            .context("Missing signed report ID")?
            .to_owned();
        submit(
            self.client
                .post(self.upload_url.join("/tx")?)
                .json(&transaction),
            false,
        )
        .await?;
        if data.chunks.len() > 1 {
            let url = self.upload_url.join("/chunk")?;
            for chunk in &data.chunks {
                submit(
                    self.client.post(url.clone()).json(&data.chunk_body(chunk)),
                    true,
                )
                .await?;
            }
        }
        if let Some(config) = self.seed {
            let client = self.client.clone();
            let upload = self.upload_url.clone();
            let id = id.clone();
            tokio::spawn(async move {
                if let Err(error) = seed_report_chunks(&client, &upload, &id, &data, config).await {
                    eprintln!("Report chunk seeding failed for {id}: {error}");
                }
            });
        }
        Ok((report, id))
    }
}

async fn peer_status(request: RequestBuilder) -> Option<StatusCode> {
    Some(
        timeout(PEER_TIMEOUT, request.send())
            .await
            .ok()?
            .ok()?
            .status(),
    )
}

// Never follow the peer list to arbitrary hosts or private services.
fn eligible_peer(address: SocketAddr, upload: &Url) -> bool {
    if address.port() == 0 {
        return false;
    }
    if upload.scheme() == "http"
        && upload.host_str() == Some(address.ip().to_string().as_str())
        && upload.port_or_known_default() == Some(address.port())
    {
        return true;
    }
    match address.ip() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !matches!(a, 0 | 224..=255)
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
                && !(a == 198 && (18..=19).contains(&b))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (a & 0xe000) == 0x2000
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && a != 0x2002
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

async fn seed_report_chunks(
    client: &Client,
    upload: &Url,
    id: &str,
    data: &ReportData,
    config: SeedConfig,
) -> Result<()> {
    let url = upload.join(&format!("/tx/{id}/offset"))?;
    let mined = timeout(config.deadline, async {
        loop {
            if let Ok(body) = request_body(client.get(url.clone()), 4096).await
                && let Ok(value) = serde_json::from_slice::<Value>(&body)
                && value.get("offset").is_some()
                && value.get("size").is_some()
            {
                break value;
            }
            sleep(config.poll_interval).await;
        }
    })
    .await
    .context("Report not mined before chunk seeding deadline")?;
    let offset = mined["offset"]
        .as_str()
        .context("Invalid mined report offset")?;
    ensure!(
        offset.bytes().all(|b| b.is_ascii_digit()) && mined["size"] == data.bytes.len().to_string(),
        "Mined report geometry does not match uploaded data"
    );
    let end = offset.parse::<u128>()?;
    let start = end
        .checked_sub(data.bytes.len() as u128 - 1)
        .context("Invalid mined report range")?;
    let body = request_body(client.get(upload.join("/peers")?), 1024 * 1024).await?;
    let candidates: Vec<Value> = serde_json::from_slice(&body)?;
    let mut peers = Vec::new();
    let count = config.peer_count.min(5);
    for candidate in candidates.iter().filter_map(Value::as_str).take(count * 4) {
        let Ok(peer) = candidate.parse::<SocketAddr>() else {
            continue;
        };
        if !eligible_peer(peer, upload) || peers.contains(&peer) {
            continue;
        }
        if peer_status(client.get(format!("http://{peer}/info"))).await == Some(StatusCode::OK) {
            peers.push(peer);
            if peers.len() == count {
                break;
            }
        }
    }
    ensure!(
        !peers.is_empty(),
        "No responsive peers to check report chunks"
    );
    let mut unseeded = 0;
    for chunk in &data.chunks {
        let end = start + (chunk.range.end - 1) as u128;
        let statuses = join_all(
            peers
                .iter()
                .map(|peer| peer_status(client.get(format!("http://{peer}/chunk/{end}")))),
        )
        .await;
        if statuses.contains(&Some(StatusCode::OK)) {
            continue;
        }
        let body = data.chunk_body(chunk);
        let posted = join_all(
            peers
                .iter()
                .map(|peer| peer_status(client.post(format!("http://{peer}/chunk")).json(&body))),
        )
        .await;
        if !posted
            .iter()
            .any(|status| matches!(status, Some(StatusCode::OK | StatusCode::SEE_OTHER)))
        {
            unseeded += 1;
        }
    }
    ensure!(
        unseeded == 0,
        "{unseeded} report chunks could not be seeded"
    );
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use std::{
        io::Read,
        sync::{LazyLock, Mutex, atomic::Ordering},
    };

    use axum::{
        Json, Router,
        routing::{get, post},
    };
    use flate2::read::GzDecoder;
    use tokio::net::TcpListener;

    use super::*;
    use crate::{
        observer::report::{GatewayRound, Timings, failed_gateway_summary_from_report},
        transactions::{decode_transaction, verify_transaction},
        validate_data_path,
    };

    static KEY: LazyLock<RsaPrivateKey> =
        LazyLock::new(|| RsaPrivateKey::new(&mut OsRng, 2048).unwrap());

    pub(in crate::observer) fn wallet() -> ArweaveJwk {
        let key = &*KEY;
        let encode = |integer: &BigUint| B64.encode(integer.to_bytes_be());
        let jwk = json!({
            "kty": "RSA", "n": encode(key.n()), "e": encode(key.e()), "d": encode(key.d()),
            "p": encode(&key.primes()[0]), "q": encode(&key.primes()[1]),
            "dp": encode(key.dp().unwrap()), "dq": encode(key.dq().unwrap()),
            "qi": encode(&key.crt_coefficient().unwrap()),
        });
        ArweaveJwk::from_json(&Zeroizing::new(jwk.to_string())).unwrap()
    }

    fn report() -> ObserverReport {
        ObserverReport {
            format_version: REPORT_FORMAT_VERSION,
            observer_address: "observer".into(),
            epoch_index: 12,
            epoch_start_height: 345,
            epoch_start_timestamp: 1000,
            epoch_end_timestamp: 2000,
            generated_at: 2,
            gateway_assessments: Default::default(),
        }
    }

    #[test]
    fn jwk_uses_raw_modulus_for_wallet_address() {
        let key = wallet();
        let modulus = KEY.n().to_bytes_be();
        assert_eq!(key.owner_base64url(), B64.encode(&modulus));
        assert_eq!(key.wallet_address(), B64.encode(sha256(&[&modulus])));
        let error = ArweaveJwk::from_json(r#"{"d":"private-value"}"#)
            .err()
            .unwrap();
        assert!(!format!("{error:#}").contains("private-value"));
    }

    #[test]
    fn fee_counts_exact_chunk_multiples_without_empty_leaves() {
        for chunks in [1, 2, 3] {
            let boundary = chunks * MAX_CHUNK_SIZE;
            assert_eq!(fee_chunks(boundary - 1), chunks);
            assert_eq!(fee_chunks(boundary), chunks);
            assert_eq!(fee_chunks(boundary + 1), chunks + 1);
        }
    }

    #[test]
    fn oversized_rounds_keep_timings_and_votes_in_the_original_tier() -> Result<()> {
        let mut expected = report();
        let gateway = expected
            .gateway_assessments
            .entry("gateway".into())
            .or_default();
        gateway
            .ownership_assessment
            .expected_wallets
            .push("wallet".into());
        gateway.ownership_assessment.timings = Some(Timings {
            total: Some(12.5),
            ..Default::default()
        });
        let mut enriched = expected.clone();
        let gateway = enriched.gateway_assessments.get_mut("gateway").unwrap();
        gateway.rounds.push(GatewayRound {
            name_totals_ms: (0..10000u32)
                .map(|i| (B64.encode(sha256(&[&i.to_be_bytes()])), 12.5))
                .collect(),
            ..Default::default()
        });
        assert!(gzip_report(&enriched)?.len() > MAX_CHUNK_SIZE);
        let failures = failed_gateway_summary_from_report(&enriched);
        assert_eq!(failures, ["wallet"]);
        let (fitted, gzip) = fit_report(enriched)?;
        assert_eq!(fitted, expected);
        assert!(gzip.len() <= MAX_CHUNK_SIZE);
        let mut bytes = Vec::new();
        GzDecoder::new(gzip.as_slice()).read_to_end(&mut bytes)?;
        let replay = ObserverReport::from_json(&bytes)?;
        assert_eq!(replay, fitted);
        assert_eq!(failed_gateway_summary_from_report(&replay), failures);
        Ok(())
    }

    #[test]
    fn rebalances_small_tails_and_commits_to_empty_leaves() -> Result<()> {
        let max = MAX_CHUNK_SIZE;
        for (size, lengths) in [
            (7, vec![7]),
            (max, vec![max]),
            (max + 1, vec![max / 2 + 1, max / 2]),
            (max + MIN_CHUNK_SIZE, vec![max, MIN_CHUNK_SIZE]),
            (max * 2, vec![max, max]),
            (max * 2 + 3, vec![max, max / 2 + 2, max / 2 + 1]),
            (max * 4 + 40000, vec![max, max, max, max, 40000]),
        ] {
            let data = ReportData::new((0..size).map(|n| n as u8).collect());
            assert_eq!(
                data.chunks
                    .iter()
                    .map(|c| c.range.len())
                    .collect::<Vec<_>>(),
                lengths
            );
            if size == max {
                let left = hash_leaf(&sha256(&[&data.bytes]), &note(max));
                let right = hash_leaf(&sha256(&[b""]), &note(max));
                assert_eq!(data.root, hash_branch(&left, &right, &note(max)));
            }
            for chunk in &data.chunks {
                let proof = validate_data_path(
                    &data.root,
                    size as u128,
                    (chunk.range.end - 1) as u128,
                    crate::MERKLE_REBASE_SUPPORT_THRESHOLD,
                    &chunk.path,
                )?;
                assert_eq!(proof.start, chunk.range.start as u128);
                assert_eq!(proof.end, chunk.range.end as u128);
                assert_eq!(proof.data_hash, sha256(&[&data.bytes[chunk.range.clone()]]));
            }
        }
        Ok(())
    }

    #[test]
    fn signed_v2_report_verifies_with_gateway() -> Result<()> {
        let data = ReportData::new(b"report".to_vec());
        let mut tx = sign_transaction(
            &wallet(),
            &data,
            &report_tags(&report()),
            &B64.encode([7; 48]),
            "123",
        )?;
        assert_eq!(tx["data"], B64.encode(&data.bytes));
        assert_eq!(tx["tags"].as_array().unwrap().len(), 10);
        let signed = decode_transaction(tx.clone())?;
        verify_transaction(&signed, &signed.id, 2_000_000)?;
        tx["reward"] = json!("124");
        let tampered = decode_transaction(tx)?;
        assert!(verify_transaction(&tampered, &signed.id, 2_000_000).is_err());
        Ok(())
    }

    pub(in crate::observer) async fn mock(routes: Router) -> Result<Url> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let routes = routes.route(
            "/peers",
            get(move || async move { Json(json!([addr.to_string()])) }),
        );
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        Ok(Url::parse(&format!("http://{addr}"))?)
    }

    #[tokio::test]
    async fn existing_report_skips_upload() -> Result<()> {
        let wallet = wallet();
        let owner = wallet.wallet_address().to_owned();
        let url = mock(Router::new().route(
            "/graphql",
            post(move |Json(body): Json<Value>| async move {
                assert_eq!(body["variables"]["owners"], json!([owner]));
                let tags = body["variables"]["tags"].as_array().unwrap();
                assert_eq!(tags.len(), 7);
                assert!(tags.contains(&json!({"name":"AR-IO-Epoch-Index","values":["12"]})));
                Json(
                    json!({"data":{"transactions":{"edges":[{"node":{"id":B64.encode([3;32])}}]}}}),
                )
            }),
        ))
        .await?;
        let sink = ArweaveReportSink::new(url.clone(), url, wallet, None)?;
        let directory = tempfile::tempdir()?;
        let (_, id) = sink.save_report(report(), directory.path()).await?;
        assert_eq!(id, B64.encode([3; 32]));
        Ok(())
    }

    #[tokio::test]
    async fn existing_report_lookup_is_scoped_by_observer_address() -> Result<()> {
        let lookups = Arc::new(Mutex::new(Vec::new()));
        let seen = lookups.clone();
        let posted = Arc::new(Mutex::new(Vec::new()));
        let saved = posted.clone();
        let existing = B64.encode([3; 32]);
        let existing_id = existing.clone();
        let url = mock(
            Router::new()
                .route(
                    "/graphql",
                    post(move |Json(body): Json<Value>| {
                        let seen = seen.clone();
                        let existing = existing.clone();
                        async move {
                            let tags = body["variables"]["tags"].clone();
                            let observer = tags
                                .as_array()
                                .unwrap()
                                .iter()
                                .find(|tag| tag["name"].as_str() == Some("AR-IO-Observer-Address"))
                                .and_then(|tag| tag["values"][0].as_str())
                                .unwrap()
                                .to_owned();
                            seen.lock().unwrap().push(tags);
                            let edges = if observer == "observer-a" {
                                json!([{"node":{"id":existing}}])
                            } else {
                                json!([])
                            };
                            Json(json!({"data":{"transactions":{"edges":edges}}}))
                        }
                    }),
                )
                .route("/tx_anchor", get(|| async { B64.encode([8; 48]) }))
                .route("/price/{size}", get(|| async { "456" }))
                .route(
                    "/tx",
                    post(move |Json(tx): Json<Value>| {
                        let saved = saved.clone();
                        async move {
                            saved.lock().unwrap().push(tx);
                            StatusCode::OK
                        }
                    }),
                ),
        )
        .await?;
        let sink = ArweaveReportSink::new(url.clone(), url, wallet(), None)?;
        let directory = tempfile::tempdir()?;
        let mut first = report();
        first.observer_address = "observer-a".into();
        let (_, first_id) = sink.save_report(first, directory.path()).await?;
        assert_eq!(first_id, existing_id);
        assert!(posted.lock().unwrap().is_empty());

        let mut second = report();
        second.observer_address = "observer-b".into();
        let (_, second_id) = sink.save_report(second, directory.path()).await?;
        let posted = posted.lock().unwrap();
        assert_eq!(posted.len(), 1);
        assert_ne!(second_id, existing_id);
        assert_eq!(posted[0]["id"].as_str(), Some(second_id.as_str()));

        let lookups = lookups.lock().unwrap();
        assert_eq!(lookups.len(), 2);
        let observer_tag = |tags: &Value| {
            tags.as_array()
                .unwrap()
                .iter()
                .find(|tag| tag["name"].as_str() == Some("AR-IO-Observer-Address"))
                .cloned()
                .unwrap()
        };
        assert_eq!(
            observer_tag(&lookups[0]),
            json!({"name":"AR-IO-Observer-Address","values":["observer-a"]})
        );
        assert_eq!(
            observer_tag(&lookups[1]),
            json!({"name":"AR-IO-Observer-Address","values":["observer-b"]})
        );
        assert_ne!(lookups[0], lookups[1]);
        Ok(())
    }

    #[tokio::test]
    async fn graphql_errors_with_empty_edges_do_not_start_upload() -> Result<()> {
        let graphql = mock(Router::new().route(
            "/graphql",
            post(|| async {
                Json(json!({
                    "errors": [{"message": "lookup failed"}],
                    "data": {"transactions": {"edges": []}}
                }))
            }),
        ))
        .await?;
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let upload = mock(Router::new().fallback(move || async move {
            seen.fetch_add(1, Ordering::Relaxed);
            StatusCode::BAD_REQUEST
        }))
        .await?;
        let sink = ArweaveReportSink::new(graphql, upload, wallet(), None)?;
        let directory = tempfile::tempdir()?;
        let error = sink
            .save_report(report(), directory.path())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "Report lookup returned GraphQL errors");
        assert_eq!(requests.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn uploads_signed_header_then_gzip_chunks() -> Result<()> {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let saved = requests.clone();
        let capture = move |Json(body): Json<Value>| async move {
            saved.lock().unwrap().push(body);
            StatusCode::OK
        };
        let url = mock(
            Router::new()
                .route(
                    "/graphql",
                    post(|| async { Json(json!({"data":{"transactions":{"edges":[]}}})) }),
                )
                .route("/tx_anchor", get(|| async { B64.encode([8; 48]) }))
                .route("/price/{size}", get(|| async { "456" }))
                .route("/tx", post(capture.clone()))
                .route("/chunk", post(capture)),
        )
        .await?;
        let sink = ArweaveReportSink::new(url.clone(), url, wallet(), None)?;
        let mut report = report();
        let ownership = &mut report
            .gateway_assessments
            .entry("gateway".into())
            .or_default()
            .ownership_assessment;
        ownership.timings = Some(Timings {
            total: Some(12.5),
            ..Default::default()
        });
        ownership.expected_wallets = (0..10000u32)
            .map(|i| B64.encode(sha256(&[&i.to_be_bytes()])))
            .collect();
        let directory = tempfile::tempdir()?;
        let (saved_report, id) = sink.save_report(report.clone(), directory.path()).await?;
        assert_eq!(saved_report, report);
        let requests = requests.lock().unwrap();
        assert!(requests.len() >= 3);
        let tx = decode_transaction(requests[0].clone())?;
        verify_transaction(&tx, &id, 2_000_000)?;
        assert!(tx.data.is_empty());
        let mut gzip = Vec::new();
        for chunk in &requests[1..] {
            assert_eq!(chunk["data_root"], tx.data_root);
            gzip.extend(B64.decode(chunk["chunk"].as_str().unwrap())?);
            assert_eq!(chunk["offset"], (gzip.len() - 1).to_string());
        }
        assert_eq!(tx.data_size, gzip.len().to_string());
        let mut bytes = Vec::new();
        GzDecoder::new(gzip.as_slice()).read_to_end(&mut bytes)?;
        assert_eq!(bytes, report.to_json()?);
        assert_eq!(bytes, fs::read(directory.path().join("epoch-12.json"))?);
        Ok(())
    }

    #[tokio::test]
    async fn seeds_only_missing_chunks_after_mining() -> Result<()> {
        let data = ReportData::new(vec![1; MAX_CHUNK_SIZE + 1]);
        let start = 900;
        let first = start + data.chunks[0].range.end - 1;
        let last = start + data.bytes.len() - 1;
        let size = data.bytes.len().to_string();
        let polls = Arc::new(AtomicUsize::new(0));
        let polled = polls.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let saved = requests.clone();
        let url = mock(
            Router::new()
                .route(
                    "/tx/report/offset",
                    get(move || async move {
                        if polled.fetch_add(1, Ordering::Relaxed) == 0 {
                            Json(json!({}))
                        } else {
                            Json(json!({"offset": last.to_string(), "size": size}))
                        }
                    }),
                )
                .route("/info", get(|| async { StatusCode::OK }))
                .route(&format!("/chunk/{first}"), get(|| async { StatusCode::OK }))
                .route(
                    &format!("/chunk/{last}"),
                    get(|| async { StatusCode::NOT_FOUND }),
                )
                .route(
                    "/chunk",
                    post(move |Json(chunk): Json<Value>| async move {
                        saved.lock().unwrap().push(chunk);
                        StatusCode::SEE_OTHER
                    }),
                ),
        )
        .await?;
        let config = SeedConfig {
            poll_interval: Duration::from_millis(1),
            deadline: Duration::from_secs(5),
            ..Default::default()
        };
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        seed_report_chunks(&client, &url, "report", &data, config).await?;
        assert_eq!(polls.load(Ordering::Relaxed), 2);
        assert_eq!(
            *requests.lock().unwrap(),
            [data.chunk_body(&data.chunks[1])]
        );
        Ok(())
    }
}
