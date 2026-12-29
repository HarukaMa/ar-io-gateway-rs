use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    future::Future,
    io,
    net::SocketAddr,
    path::{Path as FilePath, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll, Waker},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Extension, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, State},
    http::{
        HeaderMap, HeaderValue, Method, Request, StatusCode, Uri,
        header::{CACHE_CONTROL, HOST},
        uri::Authority,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::{Signer, SigningKey};
use parking_lot::Mutex;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;
use tokio::{
    io::{AsyncRead, ReadBuf},
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
    time::{Instant as StreamInstant, MissedTickBehavior, interval, sleep_until},
};
use tokio_util::io::ReaderStream;

use super::{
    Config, Gateway, VerifiedChunk, VerifiedData,
    content::{Content, ContentReader},
    decode_fixed,
    profiling::{self, Profile, Stage, measure},
    take,
};

mod admission;
use admission::{Admission, RequestClass, RequestPermit};

const ARNS_CONFIG_DISCRIMINATOR: [u8; 8] = [117, 20, 158, 16, 49, 85, 82, 24];
const ARNS_RECORD_DISCRIMINATOR: [u8; 8] = [53, 158, 42, 125, 7, 132, 104, 188];
const ANT_RECORD_DISCRIMINATOR: [u8; 8] = [225, 94, 70, 240, 82, 45, 135, 81];
const ARNS_CONFIG_SEED: &[u8] = b"arns_config";
const ARNS_RECORD_SEED: &[u8] = b"arns_record";
const ANT_RECORD_SEED: &[u8] = b"ant_record";
const MAX_SOLANA_ACCOUNT_BYTES: usize = 4096;
const MAX_ANT_RECORDS: usize = 1024;
const MAX_CACHED_ARNS_RESOLUTIONS: usize = 4096;
// Grace period is a program-wide setting that only matters for names past their lease end.
const ARNS_CONFIG_TTL: Duration = Duration::from_secs(3600);
const MANIFEST_CONTENT_TYPE: &str = "application/x.arweave-manifest+json";
const MAX_MANIFEST_BYTES: usize = 10 * 1024 * 1024;
const MAX_MANIFEST_PATH_BYTES: usize = 4096;
const MAX_CACHED_MANIFEST_PATHS: usize = 1024;
const RESPONSE_CHUNK_BYTES: usize = 64 * 1024;
// ponytail: cap Range parsing and multipart bookkeeping; raise only for a measured client need.
const MAX_RANGE_HEADER_BYTES: usize = 8 * 1024;
const MAX_BYTE_RANGES: usize = 16;

struct RootHost {
    host: String,
    apex_name: Option<String>,
    wallet: Option<String>,
    signer: Option<HttpSigner>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityFileEntry {
    host: String,
    wallet: String,
    keypair_path: PathBuf,
}

#[derive(Clone, Copy)]
struct RequestIdentity(Option<usize>);

pub struct ServerConfig {
    listen_addr: SocketAddr,
    arns_root_hosts: Vec<RootHost>,
    apex_tx_id: Option<String>,
    apex_max_age: u64,
    arns: ArnsResolver,
    core_program_id: String,
    gar_program_id: String,
    max_concurrent_requests: usize,
    bundler_urls: Vec<String>,
    owned_wallets: HashSet<[u8; 32]>,
    max_expected_data_item_indexing_interval_seconds: Option<u64>,
    indexes: Option<Arc<crate::index_publication::Publisher>>,
}

impl ServerConfig {
    pub(crate) fn diagnostic_target(&self, input: &str) -> Result<(String, Option<String>)> {
        ensure!(input.len() <= 8192, "diagnostic input exceeds size limit");
        if !input.contains("://") {
            if decode_fixed::<32>(input, "data ID").is_ok() {
                return Ok((input.to_owned(), None));
            }
            let name = input.to_ascii_lowercase();
            split_arns_name(&name)?;
            return Ok((name, None));
        }
        let url = Url::parse(input).context("invalid diagnostic URL")?;
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "URL must use HTTP or HTTPS"
        );
        ensure!(
            url.username().is_empty() && url.password().is_none(),
            "URL credentials are unsupported"
        );
        let path = percent_encoding::percent_decode_str(url.path())
            .decode_utf8()
            .context("URL path is not UTF-8")?;
        let path = path.strip_prefix('/').unwrap_or(&path);
        ensure!(
            path.len() <= MAX_MANIFEST_PATH_BYTES,
            "manifest path exceeds size limit"
        );
        let (first, rest) = path.split_once('/').unwrap_or((path, ""));
        if first == "raw" {
            decode_fixed::<32>(rest, "raw data ID")?;
            return Ok((rest.to_owned(), None));
        }
        if decode_fixed::<32>(first, "data ID").is_ok() {
            return Ok((first.to_owned(), Some(rest.to_owned())));
        }
        ensure!(!is_data_id_shape(first), "invalid data ID");
        let host = url
            .host_str()
            .context("URL has no hostname")?
            .trim_end_matches('.');
        let mut headers = HeaderMap::new();
        headers.insert(HOST, host.parse()?);
        let name = if self.root_host(host).is_some() {
            if self.root_host(host).is_some_and(|root| root.host == host)
                && let Some(id) = &self.apex_tx_id
            {
                return Ok((id.clone(), Some(path.to_owned())));
            }
            arns_name(&headers, self).context("URL has no ArNS name or data ID")?
        } else {
            ensure!(
                host.parse::<std::net::IpAddr>().is_err(),
                "URL has no ArNS name or data ID"
            );
            let name = host.split_once('.').context("URL has no ArNS subdomain")?.0;
            ensure!(
                name != "www" && (name.len() <= 51 || name.contains('_')),
                "URL has no ArNS name or data ID"
            );
            split_arns_name(name)?;
            name.to_owned()
        };
        Ok((name, Some(path.to_owned())))
    }

    pub fn new(
        listen_addr: &str,
        arns_root_host: &str,
        solana_rpc_url: &str,
        arns_program_id: &str,
        ant_program_id: &str,
        max_concurrent_requests: usize,
    ) -> Result<Self> {
        let listen_addr = listen_addr.parse().context("invalid AR_IO_LISTEN_ADDR")?;
        let arns_root_hosts = arns_root_host
            .split(',')
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(|host| {
                let host = host.trim_end_matches('.').to_ascii_lowercase();
                validate_host(&host)?;
                Ok(RootHost {
                    host,
                    apex_name: None,
                    wallet: None,
                    signer: None,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let arns = ArnsResolver::new(solana_rpc_url, arns_program_id, ant_program_id)?;
        ensure!(
            max_concurrent_requests > 0,
            "AR_IO_MAX_CONCURRENT_REQUESTS must be positive"
        );

        Ok(Self {
            listen_addr,
            arns_root_hosts,
            apex_tx_id: None,
            apex_max_age: 3600,
            arns,
            core_program_id: "73YoECm6NKXpVRoe5f1Q9BcP5DJGPFUjnFy6AxBE5Nvh".to_owned(),
            gar_program_id: "89fNiiwgpFSPHKuqfNUkgYTYjtAJAhyqHjXmgXeppGpf".to_owned(),
            max_concurrent_requests,
            bundler_urls: vec!["https://turbo.ardrive.io/".to_owned()],
            owned_wallets: HashSet::new(),
            max_expected_data_item_indexing_interval_seconds: None,
            indexes: None,
        })
    }

    pub fn with_routing(
        mut self,
        apex_tx_id: Option<&str>,
        apex_names: Option<&str>,
        apex_max_age: u64,
    ) -> Result<Self> {
        ensure!(
            apex_tx_id.is_none() || apex_names.is_none(),
            "APEX_TX_ID and APEX_ARNS_NAME are mutually exclusive"
        );
        ensure!(apex_max_age > 0, "CACHE_APEX_MAX_AGE must be positive");
        if let Some(id) = apex_tx_id {
            decode_fixed::<32>(id, "APEX_TX_ID")?;
            self.apex_tx_id = Some(id.to_owned());
        }
        if let Some(names) = apex_names {
            let names: Vec<_> = names.split(',').map(str::trim).collect();
            ensure!(
                !self.arns_root_hosts.is_empty(),
                "APEX_ARNS_NAME requires ARNS_ROOT_HOST"
            );
            ensure!(
                names.len() == 1 || names.len() <= self.arns_root_hosts.len(),
                "too many APEX_ARNS_NAME entries"
            );
            for (index, root) in self.arns_root_hosts.iter_mut().enumerate() {
                let name = if names.len() == 1 {
                    names.first()
                } else {
                    names.get(index)
                };
                if let Some(name) = name.filter(|name| !name.is_empty()) {
                    let name = name.to_ascii_lowercase();
                    split_arns_name(&name)?;
                    root.apex_name = Some(name);
                }
            }
        }
        self.apex_max_age = apex_max_age;
        Ok(self)
    }

    fn root_host_index(&self, host: &str) -> Option<usize> {
        self.arns_root_hosts
            .iter()
            .enumerate()
            .filter(|(_, root)| {
                host.strip_suffix(&root.host)
                    .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
            })
            .max_by_key(|(_, root)| root.host.len())
            .map(|(index, _)| index)
    }

    fn root_host(&self, host: &str) -> Option<&RootHost> {
        self.root_host_index(host)
            .map(|index| &self.arns_root_hosts[index])
    }

    pub fn with_info(
        mut self,
        core_program_id: Option<&str>,
        gar_program_id: Option<&str>,
        bundler_urls: Option<&str>,
        max_expected_data_item_indexing_interval_seconds: Option<u64>,
    ) -> Result<Self> {
        if let Some(program_id) = core_program_id {
            decode_pubkey(program_id, "ARIO_CORE_PROGRAM_ID")?;
            self.core_program_id = program_id.to_owned();
        }
        if let Some(program_id) = gar_program_id {
            decode_pubkey(program_id, "ARIO_GAR_PROGRAM_ID")?;
            self.gar_program_id = program_id.to_owned();
        }
        if let Some(urls) = bundler_urls {
            self.bundler_urls = urls
                .split(',')
                .map(|url| {
                    let url = url.trim();
                    let parsed = Url::parse(url).context("invalid URL in BUNDLER_URLS")?;
                    ensure!(
                        matches!(parsed.scheme(), "http" | "https"),
                        "BUNDLER_URLS must use HTTP or HTTPS"
                    );
                    ensure!(
                        parsed.username().is_empty()
                            && parsed.password().is_none()
                            && parsed.fragment().is_none(),
                        "BUNDLER_URLS must not contain credentials or fragments"
                    );
                    Ok(url.to_owned())
                })
                .collect::<Result<Vec<_>>>()?;
        }
        self.max_expected_data_item_indexing_interval_seconds =
            max_expected_data_item_indexing_interval_seconds;
        Ok(self)
    }

    pub fn with_signing(
        mut self,
        host: &str,
        wallet: &str,
        keypair: &[u8; 64],
        bind_request: bool,
    ) -> Result<Self> {
        let wallet_key = decode_pubkey(wallet, "gateway wallet")?;
        let signer = HttpSigner::new(&wallet_key, keypair, bind_request)?;
        let root = self
            .arns_root_hosts
            .iter_mut()
            .find(|root| root.host == host)
            .context("signing host is not a configured gateway root")?;
        ensure!(
            root.wallet.is_none(),
            "gateway identity is already configured"
        );
        root.wallet = Some(wallet.to_owned());
        root.signer = Some(signer);
        self.owned_wallets.insert(wallet_key);
        Ok(self)
    }

    pub fn with_identities_file(
        mut self,
        path: &FilePath,
        sign_responses: bool,
        bind_request: bool,
    ) -> Result<Self> {
        let bytes = fs::read(path).context("cannot read AR_IO_IDENTITIES_FILE")?;
        let entries: Vec<IdentityFileEntry> =
            serde_json::from_slice(&bytes).context("invalid AR_IO_IDENTITIES_FILE")?;
        ensure!(
            !entries.is_empty(),
            "AR_IO_IDENTITIES_FILE must not be empty"
        );
        self.arns_root_hosts.clear();
        self.owned_wallets.clear();
        for entry in entries {
            let host = entry.host.trim_end_matches('.').to_ascii_lowercase();
            validate_host(&host)?;
            ensure!(
                !self.arns_root_hosts.iter().any(|root| root.host == host),
                "duplicate gateway identity host"
            );
            let wallet_key = decode_pubkey(&entry.wallet, "gateway wallet")?;
            let signer = if sign_responses {
                let key_path = if entry.keypair_path.is_absolute() {
                    entry.keypair_path
                } else {
                    path.parent()
                        .unwrap_or_else(|| FilePath::new("."))
                        .join(entry.keypair_path)
                };
                let mut raw = fs::read(key_path).context("cannot read gateway keypair file")?;
                let parsed = serde_json::from_slice::<Vec<u8>>(&raw);
                raw.fill(0);
                let mut key_bytes =
                    parsed.map_err(|_| anyhow::anyhow!("invalid gateway keypair file"))?;
                let result = <&[u8; 64]>::try_from(key_bytes.as_slice())
                    .context("gateway keypair file must contain 64 bytes")
                    .and_then(|keypair| HttpSigner::new(&wallet_key, keypair, bind_request));
                key_bytes.fill(0);
                Some(result?)
            } else {
                None
            };
            self.arns_root_hosts.push(RootHost {
                host,
                apex_name: None,
                wallet: Some(entry.wallet),
                signer,
            });
            self.owned_wallets.insert(wallet_key);
        }
        Ok(self)
    }

    /// Publish the bands under `dir` as the first gateway identity.
    pub fn with_indexes(mut self, dir: &FilePath) -> Result<Self> {
        let root = self
            .arns_root_hosts
            .first()
            .context("AR_IO_INDEXES_DIR requires AR_IO_IDENTITIES_FILE")?;
        let signer = root
            .signer
            .as_ref()
            .context("AR_IO_INDEXES_DIR requires HTTPSIG signing keys")?;
        let wallet = root
            .wallet
            .as_deref()
            .context("the first identity has no wallet")?;
        self.indexes = Some(crate::index_publication::Publisher::start(
            dir.to_owned(),
            &root.host,
            wallet,
            signer.key.clone(),
        )?);
        Ok(self)
    }
}

struct AppState {
    gateway: Gateway,
    config: ServerConfig,
    offsets: Option<Arc<OffsetReader>>,
    admission: Admission,
    diagnostic_permits: Semaphore,
    started_at: Instant,
    indexing_status: Mutex<serde_json::Value>,
}

pub(crate) struct ArnsResolver {
    solana_rpc_url: Url,
    arns_program_id: String,
    ant_program_id: String,
    arns_cache: Arc<Mutex<ArnsCache>>,
    arns_flights:
        crate::shared::Flights<String, Result<Option<Arc<Resolution>>, super::RetrievalFailure>>,
}

#[derive(Serialize)]
pub(crate) struct Resolution {
    name: String,
    basename: String,
    record: String,
    pub(crate) resolved_id: String,
    pub(crate) ttl: u32,
    ant_id: String,
    pub(crate) limit: u16,
    pub(crate) index: usize,
    resolved_at: u128,
    #[serde(skip)]
    expires_at: StreamInstant,
}

#[derive(Default)]
struct ArnsCache {
    entries: HashMap<String, (Arc<Resolution>, u128)>,
    clock: u128,
    grace_period: Option<(StreamInstant, i64)>,
}

impl ArnsCache {
    fn get(&mut self, name: &str) -> Option<Arc<Resolution>> {
        let (resolution, used) = self.entries.get_mut(name)?;
        if resolution.expires_at <= StreamInstant::now() {
            self.entries.remove(name);
            return None;
        }
        self.clock += 1;
        *used = self.clock;
        Some(resolution.clone())
    }

    fn insert(&mut self, resolution: Arc<Resolution>) {
        if resolution.expires_at <= StreamInstant::now() {
            return;
        }
        self.clock += 1;
        self.entries
            .insert(resolution.name.clone(), (resolution, self.clock));
        if self.entries.len() > MAX_CACHED_ARNS_RESOLUTIONS {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(name, _)| name.clone())
                .unwrap();
            self.entries.remove(&oldest);
        }
    }
}

#[derive(Deserialize)]
struct Manifest {
    manifest: String,
    version: String,
    #[serde(default)]
    index: serde_json::Value,
    #[serde(default)]
    fallback: serde_json::Value,
    #[serde(default)]
    paths: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ManifestResolution {
    pub(crate) id: String,
    pub(crate) fallback: bool,
}

#[derive(Default)]
pub(crate) struct ManifestCache {
    entries: HashMap<String, CachedManifest>,
    paths: usize,
    clock: u128,
}

struct CachedManifest {
    digest: String,
    paths: HashMap<String, Option<ManifestResolution>>,
    used: u128,
}

impl ManifestCache {
    fn get(&mut self, verified: &VerifiedData, path: &str) -> Option<Option<ManifestResolution>> {
        let manifest = self.entries.get_mut(&verified.id)?;
        if manifest.digest != verified.etag {
            return None;
        }
        let resolution = manifest.paths.get(path)?.clone();
        self.clock += 1;
        manifest.used = self.clock;
        Some(resolution)
    }

    fn insert(&mut self, verified: &VerifiedData, path: &str, target: Option<ManifestResolution>) {
        if self
            .entries
            .get(&verified.id)
            .is_some_and(|entry| entry.digest != verified.etag)
        {
            self.paths -= self.entries.remove(&verified.id).unwrap().paths.len();
        }
        self.clock += 1;
        let manifest = self
            .entries
            .entry(verified.id.clone())
            .or_insert_with(|| CachedManifest {
                digest: verified.etag.clone(),
                paths: HashMap::new(),
                used: self.clock,
            });
        manifest.used = self.clock;
        if manifest.paths.insert(path.to_owned(), target).is_none() {
            self.paths += 1;
        }
        while self.paths > MAX_CACHED_MANIFEST_PATHS {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.used)
                .map(|(id, _)| id.clone())
                .unwrap();
            self.paths -= self.entries.remove(&oldest).unwrap().paths.len();
        }
    }
}

#[derive(Serialize)]
struct ChunkJsonResponse<'a> {
    chunk: &'a str,
    data_path: &'a str,
    tx_path: &'a str,
    packing: &'static str,
}

struct ArnsRecord<'a> {
    name: &'a str,
    ant: [u8; 32],
    undername_limit: u16,
    end_timestamp: Option<i64>,
    bump: u8,
}

struct AntRecord {
    undername: String,
    target: String,
    target_protocol: u8,
    ttl: u32,
    priority: Option<u32>,
    bump: u8,
}

pub async fn serve(gateway: Gateway, config: ServerConfig) -> Result<()> {
    let profile_limit = std::env::var("AR_IO_HTTP_PROFILE_LIMIT")
        .unwrap_or_else(|_| "0".into())
        .parse::<usize>()
        .context("invalid AR_IO_HTTP_PROFILE_LIMIT")?;
    ensure!(profile_limit <= 256, "AR_IO_HTTP_PROFILE_LIMIT exceeds 256");
    let profiles = Arc::new(Semaphore::new(profile_limit));
    let listener = tokio::net::TcpListener::bind(config.listen_addr)
        .await
        .context("failed to bind HTTP listener")?;
    let gateway = gateway.with_serving_connections().await?;
    let offsets = match &gateway.block_store {
        Some(store) => Some(Arc::new(OffsetReader::new(store.offset_reader().await?))),
        None => None,
    };
    println!("listening on http://{}", listener.local_addr()?);
    let state = Arc::new(AppState {
        admission: Admission::new(config.max_concurrent_requests),
        diagnostic_permits: Semaphore::new(1),
        started_at: Instant::now(),
        indexing_status: Mutex::new(serde_json::Value::Null),
        offsets,
        gateway,
        config,
    });
    let mut refresh_tasks = JoinSet::new();
    let admission_state = state.clone();
    refresh_tasks.spawn(async move {
        admission_state
            .admission
            .log_periods(&admission_state.gateway)
            .await
    });
    let node_state = state.clone();
    refresh_tasks.spawn(async move {
        let mut ticks = interval(Duration::from_secs(10 * 60));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if let Err(error) = node_state.gateway.peers.refresh_arweave().await {
                eprintln!("Arweave peer refresh failed: {error:#}");
            }
        }
    });
    let stats_state = state.clone();
    refresh_tasks.spawn(async move {
        let mut ticks = interval(Duration::from_secs(10 * 60));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            stats_state.gateway.log_discovery_stats();
        }
    });
    let gateway_state = state.clone();
    refresh_tasks.spawn(async move {
        let mut ticks = interval(Duration::from_secs(60 * 60));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if let Err(error) = gateway_state
                .gateway
                .peers
                .refresh_gateways(
                    &gateway_state.config.arns.solana_rpc_url,
                    &gateway_state.config.gar_program_id,
                    &gateway_state.config.owned_wallets,
                )
                .await
            {
                eprintln!("Gateway peer refresh failed: {error:#}");
            }
        }
    });
    if state.gateway.block_store.is_some() {
        refresh_tasks.spawn(refresh_indexing_status(Arc::clone(&state)));
        refresh_tasks.spawn(refresh_bundle_totals(Arc::clone(&state)));
        let db_state = state.clone();
        refresh_tasks.spawn(async move {
            db_state.gateway.sample_db_round_trips().await;
        });
    }
    if state.gateway.disk_cache.is_some() {
        let cache_state = state.clone();
        refresh_tasks.spawn(async move {
            cache_state.gateway.maintain_content_cache().await;
        });
    }
    if state.gateway.block_store.is_some()
        && tag_index_sync_enabled()
        && crate::tag_index::TagIndexPaths::from_env().is_some()
    {
        let sync_config = crate::tag_index::TagIndexBuildConfig::from_env()?;
        let sync_state = state.clone();
        refresh_tasks.spawn(async move {
            let mut ticks = interval(Duration::from_secs(30));
            ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut last_progress = None;
            loop {
                ticks.tick().await;
                let Some(store) = sync_state.gateway.block_store.as_ref() else {
                    break;
                };
                let result = match store.reconnect().await {
                    Ok(connection) => {
                        crate::tag_index::build_or_catch_up_tag_index(
                            connection.client(),
                            &sync_config,
                        )
                        .await
                    }
                    Err(error) => Err(error),
                };
                match result {
                    Ok(report) => {
                        let progress = (report.watermark_object_key, report.stable_height);
                        if last_progress != Some(progress) || report.written_segments > 0 {
                            eprintln!(
                                "tag index sync: watermark {} (high {}), stable_height {}, indexed {}, scanned {}, segments +{}, compactions {}",
                                report.watermark_object_key,
                                report.high_object_key,
                                report.stable_height,
                                report.indexed_docs,
                                report.scanned_rows,
                                report.written_segments,
                                report.compactions,
                            );
                            last_progress = Some(progress);
                        }
                    }
                    Err(error) => eprintln!("tag index sync failed: {error:#}"),
                }
            }
        });
    }
    let app = Router::new()
        .merge(crate::database::graphql::router(
            state.gateway.block_store.clone(),
        )?)
        .route("/ar-io/info", get(serve_info))
        .route("/ar-io/healthcheck", get(serve_healthcheck))
        .route("/ar-io/status", get(serve_indexing_page))
        .route("/ar-io/status.json", get(serve_indexing_status))
        .route("/ar-io/diagnostics", get(serve_diagnostic_page))
        .route("/ar-io/bundles", get(serve_bundle_page))
        .route(
            "/ar-io/bundles/inspect",
            post(serve_bundle_inspection).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/ar-io/diagnostics/run",
            post(serve_diagnostic).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route("/ar-io/peers", get(serve_peers))
        .route("/ar-io/resolver/{name}", get(serve_resolver))
        .route("/ar-io/offsets/{id}", get(serve_offsets))
        .route("/ar-io/indexes", get(serve_index_publication))
        .route("/ar-io/indexes/{*path}", get(serve_index_path))
        .route("/", get(serve_arns))
        .route("/chunk/{offset}", get(serve_chunk))
        .route("/chunk/{offset}/data", get(serve_chunk_data))
        .route("/raw/{id}", get(serve_raw))
        .route("/raw/{id}/", get(serve_raw))
        .route("/{*path}", get(serve_path))
        .layer(middleware::from_fn_with_state(state.clone(), sign_response))
        .layer(middleware::from_fn(cors_response))
        .layer(middleware::from_fn(
            move |request: Request<Body>, next: Next| {
                let profile = http_profile(&request, &profiles);
                async move {
                    let run = crate::HTTP_CACHE_LOOKUP.scope((), next.run(request));
                    let Some(profile) = profile else {
                        return run.await;
                    };
                    profile.phase(1);
                    let response = profiling::scope(Some(profile.clone()), run).await;
                    if response.status().is_success() {
                        profile.phase(2);
                    } else {
                        profile.finish("non_success");
                    }
                    response
                }
            },
        ))
        .with_state(state);
    let result = axum::serve(listener, app)
        .await
        .context("HTTP server failed");
    refresh_tasks.shutdown().await;
    result
}

fn tag_index_sync_enabled() -> bool {
    std::env::var("AR_IO_TAG_INDEX_SYNC")
        .map(|value| !value.trim().eq_ignore_ascii_case("false"))
        .unwrap_or(true)
}

fn http_profile(request: &Request<Body>, budget: &Semaphore) -> Option<Arc<Profile>> {
    if request.method() != Method::GET || request.headers().get("x-ar-io-profile")? != "1" {
        return None;
    }
    let route = match request.uri().path() {
        "/" => "root",
        path if path.starts_with("/raw/") => "raw",
        _ => return None,
    };
    budget.try_acquire().ok()?.forget();
    Some(Profile::http(route))
}

async fn cors_response(request: Request<Body>, next: Next) -> Response {
    let mut response = if request.method() == Method::OPTIONS {
        let mut response = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header("content-length", "0")
            .header(
                "access-control-allow-methods",
                "GET,HEAD,PUT,PATCH,POST,DELETE",
            )
            .header("vary", "Access-Control-Request-Headers")
            .body(Body::empty())
            .unwrap();
        for value in request.headers().get_all("access-control-request-headers") {
            if !value.is_empty() {
                response
                    .headers_mut()
                    .append("access-control-allow-headers", value.clone());
            }
        }
        response
    } else {
        next.run(request).await
    };
    response
        .headers_mut()
        .insert("access-control-allow-origin", HeaderValue::from_static("*"));
    response.headers_mut().insert(
        "access-control-expose-headers",
        HeaderValue::from_static("*"),
    );
    response
}
struct HttpSigner {
    key: SigningKey,
    key_id: String,
    bind_request: bool,
}

const SIGNATURE_TRIGGERS: &[&str] = &[
    "x-ar-io-data-id",
    "x-ar-io-verified",
    "x-ar-io-stable",
    "x-ar-io-trusted",
    "x-ar-io-root-transaction-id",
    "x-arweave-owner-address",
    "x-arweave-tags-truncated",
    "x-arweave-chunk-data-root",
    "x-arweave-chunk-tx-id",
    "x-ar-io-chunk-source-type",
    "x-ar-io-index-publication",
    "x-ar-io-index-file",
    "x-ar-io-index-torrent",
    "x-ar-io-index-feed",
];
const SIGNATURE_EXTRA_HEADERS: &[&str] = &[
    "content-type",
    "content-digest",
    "repr-digest",
    "x-ar-io-root-arweave-start-offset",
    "x-ar-io-root-arweave-data-size",
    "x-ar-io-root-data-item-offset",
    "x-ar-io-root-data-offset",
    "x-ar-io-root-item-offset",
    "x-ar-io-root-item-size",
    "x-ar-io-root-path",
];

impl HttpSigner {
    fn new(wallet: &[u8; 32], keypair: &[u8; 64], bind_request: bool) -> Result<Self> {
        let key = SigningKey::from_keypair_bytes(keypair).context("invalid signing keypair")?;
        ensure!(
            &key.verifying_key().to_bytes() == wallet,
            "signing key does not match the gateway wallet"
        );
        let key_id = format!(
            "ed25519:{}",
            URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
        );
        Ok(Self {
            key,
            key_id,
            bind_request,
        })
    }

    fn sign(&self, response: &mut Response, method: &Method, path: &str) -> Result<()> {
        response.headers_mut().remove("signature");
        response.headers_mut().remove("signature-input");
        if !response.headers().keys().any(|name| {
            SIGNATURE_TRIGGERS.contains(&name.as_str()) || name.as_str().starts_with("x-arns-")
        }) {
            return Ok(());
        }
        let mut covered: Vec<&str> = response
            .headers()
            .keys()
            .map(|name| name.as_str())
            .filter(|name| {
                SIGNATURE_TRIGGERS.contains(name)
                    || SIGNATURE_EXTRA_HEADERS.contains(name)
                    || name.starts_with("x-arweave-tag-")
                    || name.starts_with("x-arns-")
            })
            .collect();
        covered.sort_unstable();
        let mut components = vec!["\"@status\"".to_owned()];
        let mut base = format!("\"@status\": {}", response.status().as_u16()).into_bytes();
        for name in covered {
            components.push(format!("\"{name}\""));
            base.extend_from_slice(format!("\n\"{name}\": ").as_bytes());
            for (index, value) in response.headers().get_all(name).iter().enumerate() {
                if index != 0 {
                    base.extend_from_slice(b", ");
                }
                base.extend_from_slice(value.as_bytes());
            }
        }
        if self.bind_request {
            components.extend(["\"@method\";req".to_owned(), "\"@path\";req".to_owned()]);
            base.extend_from_slice(
                format!("\n\"@method\";req: {method}\n\"@path\";req: {path}").as_bytes(),
            );
        }
        let created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before Unix epoch")?
            .as_secs();
        let params = format!(
            "({});created={created};keyid=\"{}\";alg=\"ed25519\"",
            components.join(" "),
            self.key_id
        );
        base.extend_from_slice(format!("\n\"@signature-params\": {params}").as_bytes());
        let signature = self.key.sign(&base);
        response
            .headers_mut()
            .insert("signature-input", format!("sig1={params}").parse()?);
        response.headers_mut().insert(
            "signature",
            format!("sig1=:{}:", STANDARD.encode(signature.to_bytes())).parse()?,
        );
        Ok(())
    }
}

async fn sign_response(
    State(state): State<Arc<AppState>>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let identity = RequestIdentity(
        request_host(request.headers())
            .as_deref()
            .and_then(|host| state.config.root_host_index(host)),
    );
    request.extensions_mut().insert(identity);
    let signing = identity
        .0
        .and_then(|index| state.config.arns_root_hosts[index].signer.as_ref())
        .map(|signer| (signer, request.method().clone(), request.uri().clone()));
    let mut response = next.run(request).await;
    if let Some((signer, method, uri)) = signing {
        if let Err(error) = signer.sign(&mut response, &method, uri.path()) {
            eprintln!("response signing failed: {error:#}");
            return empty_error_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    response
}

async fn serve_info(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<RequestIdentity>,
) -> Response {
    info_response(&state, identity)
}

fn info_response(state: &AppState, identity: RequestIdentity) -> Response {
    let root = identity.0.map(|index| &state.config.arns_root_hosts[index]);
    if root.is_none() && !state.config.owned_wallets.is_empty() {
        return empty_error_response(StatusCode::NOT_FOUND);
    }
    let (unbundle_filter, index_filter) = if state.gateway.bundle_indexer.is_some() {
        (
            serde_json::json!({"always": true}),
            state.gateway.config.index_filter.source().clone(),
        )
    } else {
        let never = serde_json::json!({"never": true});
        (never.clone(), never)
    };
    let mut info = serde_json::json!({
        "programIds": {
            "core": state.config.core_program_id,
            "gar": state.config.gar_program_id,
            "arns": state.config.arns.arns_program_id,
            "ant": state.config.arns.ant_program_id,
        },
        "ans104UnbundleFilter": unbundle_filter,
        "ans104IndexFilter": index_filter,
        "supportedManifestVersions": ["0.1.0", "0.2.0"],
        // The upstream ar-io-node release whose feature set this build tracks.
        "release": "88-rs",
        "services": {
            "bundlers": state.config.bundler_urls.iter()
                .map(|url| serde_json::json!({"url": url})).collect::<Vec<_>>(),
        },
    });
    if let Some(root) = root {
        if let Some(wallet) = &root.wallet {
            info["wallet"] = serde_json::json!(wallet);
            if root.signer.is_some() {
                info["httpsig"] = serde_json::json!({
                    "algorithm": "ed25519",
                    "solanaAddress": wallet,
                });
            }
        }
    }
    if let Some(view) = published_indexes(state, identity) {
        info["indexes"] = serde_json::json!({
            "manifestUrl": "/ar-io/indexes",
            "names": view.names,
            "feeds": view.names.iter()
                .map(|name| (name.clone(), serde_json::json!(format!("/ar-io/indexes/feed/{name}.xml"))))
                .collect::<serde_json::Map<_, _>>(),
        });
    }
    json_response(&info)
}

/// The publication served for this request's host: only the first identity publishes.
fn published_indexes(
    state: &AppState,
    identity: RequestIdentity,
) -> Option<Arc<crate::index_publication::View>> {
    (identity.0 == Some(0))
        .then(|| state.config.indexes.as_ref()?.view())
        .flatten()
}

fn index_digest_field(sha256_hex: &str) -> String {
    let bytes: Vec<u8> = (0..sha256_hex.len())
        .step_by(2)
        .filter_map(|index| u8::from_str_radix(&sha256_hex[index..index + 2], 16).ok())
        .collect();
    format!("sha-256=:{}:", STANDARD.encode(bytes))
}

fn index_response(status: StatusCode, content_type: &str, body: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header("cache-control", "no-store")
        .header("content-type", content_type)
        .body(Body::from(body))
        .unwrap()
}

fn index_not_found() -> Response {
    index_response(StatusCode::NOT_FOUND, "application/json", "{}")
}

fn if_none_match(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get("if-none-match")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .map(str::trim)
                .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == etag)
        })
}

fn served_index_bytes(
    served: &crate::index_publication::Served,
    headers: &HeaderMap,
    etag: String,
    cache_control: &str,
    content_type: &str,
    trigger: (&'static str, &str),
) -> Response {
    let builder = Response::builder()
        .header("etag", &etag)
        .header("cache-control", cache_control);
    if if_none_match(headers, &etag) {
        return builder
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap();
    }
    builder
        .header(trigger.0, trigger.1)
        .header("content-type", content_type)
        .header("content-digest", index_digest_field(&served.sha256))
        .header("content-length", served.body.len().to_string())
        .body(Body::from(served.body.clone()))
        .unwrap()
}

async fn serve_index_publication(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<RequestIdentity>,
    headers: HeaderMap,
) -> Response {
    let Some(view) = published_indexes(&state, identity) else {
        return index_not_found();
    };
    let etag = format!("\"{}\"", view.sha256);
    let builder = Response::builder()
        .header("etag", &etag)
        .header("cache-control", "public, max-age=60")
        .header("x-ar-io-index-publication", "1");
    if headers
        .get("if-none-match")
        .and_then(|value| value.to_str().ok())
        == Some(etag.as_str())
    {
        return builder
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap();
    }
    builder
        .header("content-type", "application/json")
        .header("content-digest", index_digest_field(&view.sha256))
        .header("content-length", view.document.len().to_string())
        .body(Body::from(view.document.clone()))
        .unwrap()
}

async fn serve_index_path(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<RequestIdentity>,
    Path(path): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    use crate::index_publication::{valid_index_name, valid_path_segment};
    let Some(view) = published_indexes(&state, identity) else {
        return index_not_found();
    };
    let is_hex = |value: &str, len: usize| {
        value.len() == len
            && value
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    let segments: Vec<&str> = path.split('/').collect();
    match segments.as_slice() {
        ["feed", file] => {
            let Some(name) = file
                .strip_suffix(".xml")
                .filter(|name| valid_index_name(name))
            else {
                return index_response(StatusCode::BAD_REQUEST, "text/plain", "Invalid feed name");
            };
            let Some(feed) = view.feeds.get(name) else {
                return index_not_found();
            };
            let etag = format!("\"rss2-1-{}\"", &feed.sha256[..32]);
            served_index_bytes(
                feed,
                &headers,
                etag,
                "public, max-age=60",
                "application/rss+xml; charset=utf-8",
                ("x-ar-io-index-feed", &view.sha256),
            )
        }
        ["torrents", file] => {
            let Some(infohash) = file
                .strip_suffix(".torrent")
                .filter(|hash| is_hex(hash, 40))
            else {
                return index_response(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "Invalid torrent name",
                );
            };
            let Some(torrent) = view.torrents.get(infohash) else {
                return index_not_found();
            };
            served_index_bytes(
                torrent,
                &headers,
                format!("\"{}\"", torrent.sha256),
                "public, max-age=86400",
                "application/x-bittorrent",
                ("x-ar-io-index-torrent", infohash),
            )
        }
        ["blob", digest] if is_hex(digest, 64) => match view.blobs.get(*digest) {
            Some(file) => {
                serve_index_file(
                    &state,
                    file,
                    "public, max-age=31536000, immutable",
                    &method,
                    &headers,
                )
                .await
            }
            None => index_not_found(),
        },
        ["webseed", torrent, file] if is_hex(torrent, 16) => {
            if !valid_path_segment(file) {
                return index_response(StatusCode::BAD_REQUEST, "text/plain", "Invalid file name");
            }
            match view.web_seeds.get(&format!("{torrent}/{file}")) {
                Some(entry) => {
                    serve_index_file(
                        &state,
                        entry,
                        "public, max-age=31536000, immutable",
                        &method,
                        &headers,
                    )
                    .await
                }
                None => index_not_found(),
            }
        }
        [name, band, file] => {
            if !valid_index_name(name) || !valid_path_segment(band) || !valid_path_segment(file) {
                return index_response(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "Invalid index, band or file name",
                );
            }
            match view.files.get(&format!("{name}/{band}/{file}")) {
                // A name is not an address: caches must revalidate it.
                Some(entry) => {
                    serve_index_file(&state, entry, "public, no-cache", &method, &headers).await
                }
                None => index_not_found(),
            }
        }
        _ => index_not_found(),
    }
}

/// One published file, as upstream serves it: a single range at most, and
/// never bytes that no longer match the size and time that were hashed.
async fn serve_index_file(
    state: &AppState,
    entry: &crate::index_publication::PublishedFile,
    cache_control: &str,
    method: &Method,
    headers: &HeaderMap,
) -> Response {
    let path = entry.path.clone();
    let opened = tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path)?;
        let metadata = file.metadata()?;
        let modified = crate::index_publication::modified_ns(&metadata)?;
        anyhow::Ok((file, metadata.len(), modified))
    })
    .await;
    let file = match opened {
        Ok(Ok((file, size, modified))) if size == entry.size && modified == entry.modified_ns => {
            file
        }
        result => {
            if let Ok(Err(error)) = result {
                eprintln!(
                    "published index file {} is unavailable: {error:#}",
                    entry.path.display()
                );
            }
            return Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header("cache-control", "no-store")
                .header("retry-after", "60")
                .header("content-type", "text/plain")
                .body(Body::from("Index file is being updated"))
                .unwrap();
        }
    };
    let size = entry.size as usize;
    let etag = format!("\"{}\"", entry.sha256);
    let builder = Response::builder()
        .header("etag", &etag)
        .header("accept-ranges", "bytes")
        .header("content-type", "application/octet-stream")
        .header("repr-digest", index_digest_field(&entry.sha256));
    if headers
        .get("if-none-match")
        .and_then(|value| value.to_str().ok())
        == Some(etag.as_str())
    {
        return builder
            .header("cache-control", cache_control)
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap();
    }
    let mut range = None;
    if uses_byte_range(headers) && size > 0 {
        let value = headers
            .get("range")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        match parse_byte_ranges(value, size) {
            Ok(mut ranges) => {
                ranges.sort_unstable();
                let mut merged: Vec<(usize, usize)> = Vec::new();
                for (start, end) in ranges {
                    match merged.last_mut() {
                        Some(last) if start <= last.1 + 1 => last.1 = last.1.max(end),
                        _ => merged.push((start, end)),
                    }
                }
                // Several ranges are answered with the whole file.
                if let [single] = merged.as_slice() {
                    range = Some(*single);
                }
            }
            Err(ByteRangeError::Malformed) => {
                return index_response(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "Malformed 'range' header",
                );
            }
            Err(ByteRangeError::Unsatisfiable) => {
                let mut response = index_response(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "text/plain",
                    "Range not satisfiable",
                );
                response.headers_mut().insert(
                    "content-range",
                    HeaderValue::from_str(&format!("bytes */{size}")).unwrap(),
                );
                return response;
            }
        }
    }
    let (start, end) = range.unwrap_or((0, size.saturating_sub(1)));
    let length = if size == 0 { 0 } else { end - start + 1 };
    let mut builder = builder
        .header("cache-control", cache_control)
        .header("x-ar-io-index-file", &entry.sha256)
        .header("content-length", length.to_string());
    builder = match range {
        Some(_) => builder
            .status(StatusCode::PARTIAL_CONTENT)
            .header("content-range", format!("bytes {start}-{end}/{size}")),
        None => builder
            .status(StatusCode::OK)
            .header("content-digest", index_digest_field(&entry.sha256)),
    };
    if *method == Method::HEAD || length == 0 {
        return builder.body(Body::empty()).unwrap();
    }
    let permit = match state.admission.acquire(RequestClass::Other) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let body = Content::published_file(file, size)
        .slice(start..end + 1)
        .map(|content| content_body(content, &state.gateway.config, permit));
    match body {
        Ok(body) => match body.await {
            Ok(body) => builder.body(body).unwrap(),
            Err(error) => {
                eprintln!("published index file stream failed: {error:#}");
                empty_error_response(StatusCode::INTERNAL_SERVER_ERROR)
            }
        },
        Err(error) => {
            eprintln!("published index file slice failed: {error:#}");
            empty_error_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

fn counter_rate(
    current: &serde_json::Value,
    previous: &serde_json::Value,
    elapsed: Duration,
) -> Option<f64> {
    let count = |value: &serde_json::Value| {
        value
            .as_u64()
            .map(u128::from)
            .or_else(|| value.as_str()?.parse::<u128>().ok())
    };
    if elapsed.is_zero() {
        return None;
    }
    Some(count(current)?.checked_sub(count(previous)?)? as f64 / elapsed.as_secs_f64())
}

async fn refresh_indexing_status(state: Arc<AppState>) {
    let mut ticks = interval(Duration::from_secs(30));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut previous: Option<(Instant, serde_json::Value)> = None;
    loop {
        ticks.tick().await;
        let store = state.gateway.block_store.as_ref().expect("status database");
        let result = tokio::time::timeout(Duration::from_secs(10), store.indexing_progress()).await;
        let mut snapshot = match result {
            Ok(Ok(snapshot)) => snapshot,
            error => {
                eprintln!("indexing status refresh failed: {error:?}");
                let mut snapshot = state.indexing_status.lock();
                if snapshot.is_null() {
                    *snapshot = serde_json::json!({});
                }
                snapshot["state"] = serde_json::json!("unavailable");
                continue;
            }
        };
        let tip = tokio::time::timeout(
            Duration::from_secs(5),
            state
                .gateway
                .get_json::<crate::NodeInfo>(&state.gateway.config.trusted_node_url, "info"),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .map(|info| info.height);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        snapshot["state"] = serde_json::json!("ready");
        snapshot["sampled_at"] = serde_json::json!(now);
        snapshot["trusted_tip"] = serde_json::json!(tip);
        snapshot["last_progress_at"] = serde_json::Value::Null;
        snapshot["transactions"]["per_second"] = serde_json::Value::Null;
        snapshot["bundles"]["items_per_second"] = serde_json::Value::Null;
        if let Some((started, old)) = &previous {
            snapshot["last_progress_at"] = old["last_progress_at"].clone();
            if [
                ("chain", "anchor_height"),
                ("chain", "metadata_height"),
                ("transactions", "complete"),
                ("bundles", "items"),
            ]
            .iter()
            .any(|(group, key)| snapshot[*group][*key].as_u64() > old[*group][*key].as_u64())
            {
                snapshot["last_progress_at"] = serde_json::json!(now);
            }
            let elapsed = started.elapsed();
            for (group, counter, rate) in [
                ("transactions", "complete", "per_second"),
                ("bundles", "items", "items_per_second"),
            ] {
                snapshot[group][rate] = serde_json::json!(counter_rate(
                    &snapshot[group][counter],
                    &old[group][counter],
                    elapsed
                ));
            }
        }
        previous = Some((Instant::now(), snapshot.clone()));
        let mut cached = state.indexing_status.lock();
        if let Some(totals) = cached["bundles"].as_object() {
            for (key, value) in totals {
                if !matches!(key.as_str(), "items" | "items_per_second" | "scan") {
                    snapshot["bundles"][key] = value.clone();
                }
            }
        }
        if cached["last_progress_at"].as_u64() > snapshot["last_progress_at"].as_u64() {
            snapshot["last_progress_at"] = cached["last_progress_at"].clone();
        }
        *cached = snapshot;
    }
}

async fn refresh_bundle_totals(state: Arc<AppState>) {
    let mut ticks = interval(Duration::from_secs(30));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut previous: Option<(Instant, serde_json::Value)> = None;
    loop {
        ticks.tick().await;
        let store = state.gateway.block_store.as_ref().expect("status database");
        let result = tokio::time::timeout(Duration::from_secs(10), store.indexing_totals()).await;
        let mut cached = state.indexing_status.lock();
        match result {
            Ok(Ok(mut totals)) => {
                for (counter, rate) in [
                    ("complete_roots", "completed_roots_per_second"),
                    ("completed_bytes", "completed_bytes_per_second"),
                ] {
                    totals[rate] =
                        serde_json::json!(previous.as_ref().and_then(|(started, old)| {
                            counter_rate(&totals[counter], &old[counter], started.elapsed())
                        }));
                }
                previous = Some((Instant::now(), totals.clone()));
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if totals["complete_roots"].as_u64() > cached["bundles"]["complete_roots"].as_u64()
                    && cached["bundles"]["complete_roots"].is_number()
                {
                    cached["last_progress_at"] = serde_json::json!(now);
                }
                totals["items"] = cached["bundles"]["items"].clone();
                totals["items_per_second"] = cached["bundles"]["items_per_second"].clone();
                totals["scan"] = cached["bundles"]["scan"].clone();
                totals["state"] = serde_json::json!("ready");
                totals["sampled_at"] = serde_json::json!(now);
                cached["bundles"] = totals;
            }
            error => {
                eprintln!("bundle status refresh failed: {error:?}");
                cached["bundles"]["state"] = serde_json::json!("unavailable");
            }
        }
    }
}

async fn serve_indexing_status(State(state): State<Arc<AppState>>) -> Response {
    let mut snapshot = state.indexing_status.lock().clone();
    if snapshot["state"].is_null() {
        snapshot["state"] = serde_json::json!(if state.gateway.block_store.is_some() {
            "starting"
        } else {
            "disabled"
        });
    }
    snapshot["worker"] = state
        .gateway
        .bundle_indexer
        .as_ref()
        .map_or(serde_json::Value::Null, |worker| worker.status());
    snapshot["disk_cache"] = state
        .gateway
        .disk_cache
        .as_ref()
        .map_or(serde_json::Value::Null, |cache| cache.stats());
    let mut response = json_response(&snapshot);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn serve_indexing_page() -> Response {
    let mut response = axum::response::Html(include_str!("status.html")).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn serve_diagnostic_page() -> Response {
    let mut response = axum::response::Html(include_str!("diagnostics.html")).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn serve_bundle_page() -> Response {
    let mut response = axum::response::Html(include_str!("bundles.html")).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn serve_bundle_inspection(
    State(state): State<Arc<AppState>>,
    axum::Json(request): axum::Json<crate::bundle_inspection::InspectionRequest>,
) -> Response {
    if crate::decode_fixed::<32>(&request.id, "bundle ID").is_err() {
        return error_response(StatusCode::BAD_REQUEST, "Enter a valid bundle ID");
    }
    let Ok((target, _)) = state.config.diagnostic_target(&request.id) else {
        return error_response(StatusCode::BAD_REQUEST, "Enter a valid bundle ID");
    };
    match state.gateway.blocking_reason(&target, None).await {
        Ok(None) => {}
        Ok(Some(reason)) => {
            return plain_error_response(
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
                blocked_message(&target, &reason),
            );
        }
        Err(error) => return inspection_error_response("Blocking policy lookup failed", error),
    }
    let _diagnostic = match state.diagnostic_permits.try_acquire() {
        Ok(permit) => permit,
        Err(_) => {
            return error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "An inspection or diagnostic is already running. Try again later.",
            );
        }
    };
    let _request = match state.admission.acquire(RequestClass::Other) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let task_state = state.clone();
    let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        tokio::time::timeout(
            Duration::from_secs(60),
            crate::bundle_inspection::inspect(&task_state.gateway, &request),
        )
        .await
    }));
    let mut report = match task.await {
        Ok(Ok(Ok(report))) => report,
        Ok(Ok(Err(error))) => {
            return inspection_error_response("Bundle inspection failed", error);
        }
        Ok(Err(_)) => {
            return error_response(StatusCode::GATEWAY_TIMEOUT, "Bundle inspection timed out");
        }
        Err(error) => return inspection_error_response("Bundle inspection failed", error.into()),
    };
    if let Some(items) = report["items"].as_array_mut() {
        let mut visible = Vec::with_capacity(items.len());
        for item in items.drain(..) {
            let Some(id) = item["id"].as_str() else {
                continue;
            };
            match state.gateway.blocking_reason(id, None).await {
                Ok(None) => visible.push(item),
                Ok(Some(_)) => {}
                Err(error) => {
                    return inspection_error_response("Blocking policy lookup failed", error);
                }
            }
        }
        *items = visible;
    }
    let mut response = json_response(&report);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnosticRequest {
    input: String,
}

async fn serve_diagnostic(
    State(state): State<Arc<AppState>>,
    axum::Json(request): axum::Json<DiagnosticRequest>,
) -> Response {
    let input = request.input.trim();
    let target = match state.config.diagnostic_target(input) {
        Ok((target, _)) => target,
        Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
    };
    if let Some(response) = blocked_response(&state.gateway, &target, None).await {
        return response;
    }
    let _diagnostic = match state.diagnostic_permits.try_acquire() {
        Ok(permit) => permit,
        Err(_) => {
            return error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "A diagnostic is already running. Try again later.",
            );
        }
    };
    let _request = match state.admission.acquire(RequestClass::Other) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let task_state = state.clone();
    let input = input.to_owned();
    // Keep the retrieval future off the HTTP connection's polling stack.
    let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        crate::diagnostics::diagnose_public(&task_state.gateway, &task_state.config, &input).await
    }));
    let report = match task.await {
        Ok(report) => report,
        Err(error) => return upstream_error_response("Diagnostic failed", error.into()),
    };
    if let (Some(id), Some(etag)) = (
        report["content"]["id"].as_str(),
        report["content"]["etag"].as_str(),
    ) {
        if let Some(response) =
            blocked_response(&state.gateway, id, Some(etag.trim_matches('"'))).await
        {
            return response;
        }
    }
    let mut response = json_response(&report);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn serve_resolver(State(state): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    if split_arns_name(&name).is_err() {
        return error_response(StatusCode::NOT_FOUND, "Not found");
    }
    let _permit = match state.admission.acquire(RequestClass::Arns) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let resolution = match tokio::time::timeout(
        state.gateway.config.retrieval_timeout,
        resolve_arns(&state.gateway, &state.config, name),
    )
    .await
    {
        Ok(Ok(Some(resolution))) => resolution,
        Ok(Ok(None)) => return error_response(StatusCode::NOT_FOUND, "Not found"),
        Ok(Err(error)) => return upstream_error_response("ArNS resolution failed", error),
        Err(error) => return upstream_error_response("ArNS resolution failed", error.into()),
    };
    let mut response = json_response(&serde_json::json!({
        "txId": resolution.resolved_id,
        "ttlSeconds": resolution.ttl,
        "antId": resolution.ant_id,
        "resolvedAt": resolution.resolved_at,
        "index": resolution.index,
        "limit": resolution.limit,
    }));
    for (name, value) in [
        ("x-arns-resolved-id", resolution.resolved_id.as_str()),
        ("x-arns-ttl-seconds", &resolution.ttl.to_string()),
        (
            "x-arns-ant-program-id",
            state.config.arns.ant_program_id.as_str(),
        ),
        ("x-arns-ant-id", resolution.ant_id.as_str()),
        ("x-arns-resolved-at", &resolution.resolved_at.to_string()),
        ("x-arns-record-index", &resolution.index.to_string()),
        ("x-arns-undername-limit", &resolution.limit.to_string()),
    ] {
        response.headers_mut().insert(
            name,
            HeaderValue::from_str(value).expect("validated resolution header"),
        );
    }
    response
}

#[derive(Debug)]
struct BundleOffsets {
    item_start: u64,
    data_start: u64,
    item_size: u64,
    direct_child: bool,
}

#[derive(Debug)]
struct DataOffsets {
    root: [u8; 32],
    data_size: u64,
    content_type: Option<String>,
    item: Option<BundleOffsets>,
    weave: Option<(u64, u64)>,
}

impl DataOffsets {
    fn json(&self, root_id: &str) -> serde_json::Value {
        let mut json = serde_json::json!({
            "rootTxId": root_id,
            "dataSize": self.data_size,
        });
        if let Some(content_type) = &self.content_type {
            json["contentType"] = serde_json::json!(content_type);
        }
        if let Some(item) = &self.item {
            json["rootOffset"] = serde_json::json!(item.item_start);
            json["rootDataOffset"] = serde_json::json!(item.data_start);
            json["size"] = serde_json::json!(item.item_size);
            if item.direct_child {
                json["path"] = serde_json::json!([root_id]);
            }
        }
        if let Some((start, size)) = self.weave {
            json["rootArweaveStartOffset"] = serde_json::json!(start);
            json["rootArweaveDataSize"] = serde_json::json!(size);
            json["itemArweaveStartOffset"] =
                serde_json::json!(start + self.item.as_ref().map_or(0, |item| item.item_start));
            json["dataArweaveStartOffset"] =
                serde_json::json!(start + self.item.as_ref().map_or(0, |item| item.data_start));
        }
        json
    }

    fn add_headers(&self, headers: &mut HeaderMap) {
        if let Some(item) = &self.item {
            let root_id = HeaderValue::from_str(&URL_SAFE_NO_PAD.encode(self.root)).unwrap();
            if item.direct_child {
                headers.insert("x-ar-io-root-path", root_id.clone());
            }
            headers.insert("x-ar-io-root-transaction-id", root_id);
            let offset = HeaderValue::from(item.item_start);
            headers.insert("x-ar-io-root-data-item-offset", offset.clone());
            headers.insert("x-ar-io-root-item-offset", offset);
            headers.insert("x-ar-io-root-item-size", HeaderValue::from(item.item_size));
            headers.insert(
                "x-ar-io-root-data-offset",
                HeaderValue::from(item.data_start),
            );
        }
        if let Some((start, size)) = self.weave {
            headers.insert(
                "x-ar-io-root-arweave-start-offset",
                HeaderValue::from(start),
            );
            headers.insert("x-ar-io-root-arweave-data-size", HeaderValue::from(size));
        }
    }
}

const MAX_CACHED_OFFSETS: usize = 4096;

#[derive(Default)]
struct OffsetCache {
    entries: HashMap<[u8; 32], Arc<DataOffsets>>,
    order: VecDeque<[u8; 32]>,
}

struct OffsetReader {
    store: crate::database::BlockStore,
    slot: Arc<Semaphore>,
    cache: Mutex<OffsetCache>,
}

impl OffsetReader {
    fn new(store: crate::database::BlockStore) -> Self {
        Self {
            store,
            slot: Arc::new(Semaphore::new(1)),
            cache: Mutex::new(OffsetCache::default()),
        }
    }

    fn cached(&self, id: &[u8; 32], direct: bool) -> Option<Arc<DataOffsets>> {
        self.cache
            .lock()
            .entries
            .get(id)
            .filter(|entry| !direct || entry.item.is_none())
            .cloned()
    }

    fn remember(&self, id: [u8; 32], offsets: &Arc<DataOffsets>) {
        // Misses and relative-only answers can gain a stable location later.
        if offsets.weave.is_none() {
            return;
        }
        let mut cache = self.cache.lock();
        if cache.entries.contains_key(&id) {
            return;
        }
        if cache.order.len() == MAX_CACHED_OFFSETS {
            let oldest = cache.order.pop_front().unwrap();
            cache.entries.remove(&oldest);
        }
        cache.entries.insert(id, Arc::clone(offsets));
        cache.order.push_back(id);
    }

    async fn lookup(
        self: &Arc<Self>,
        id: [u8; 32],
        direct: bool,
        timeout: Duration,
    ) -> Result<Option<Arc<DataOffsets>>> {
        if let Some(hit) = self.cached(&id, direct) {
            return Ok(Some(hit));
        }
        let slot = Arc::clone(&self.slot).try_acquire_owned()?;
        tokio::time::timeout(timeout, async {
            if let Some(hit) = self.cached(&id, direct) {
                return Ok(Some(hit));
            }
            let reader = Arc::clone(self);
            // Keep admission until PostgreSQL finishes, even when the caller leaves.
            tokio::spawn(async move {
                let _slot = slot;
                reader.read_index(&id, direct).await
            })
            .await?
        })
        .await
        .context("indexed offset lookup timed out")?
    }

    async fn root(&self, id: &[u8; 32]) -> Result<Option<Arc<DataOffsets>>> {
        if let Some(hit) = self.cached(id, true) {
            return Ok(Some(hit));
        }
        let Some(weave) = self.store.stable_transaction_weave(id).await? else {
            return Ok(None);
        };
        let offsets = Arc::new(DataOffsets {
            root: *id,
            data_size: weave.size,
            content_type: weave.content_type,
            item: None,
            weave: Some((weave.start, weave.size)),
        });
        self.remember(*id, &offsets);
        Ok(Some(offsets))
    }

    async fn read_index(&self, id: &[u8; 32], direct: bool) -> Result<Option<Arc<DataOffsets>>> {
        if !direct && let Some(indexed) = self.store.bundle_location(id).await? {
            let target = indexed.locations.last().context("missing indexed target")?;
            let mut item_start = 0u128;
            let mut data_start = 0u128;
            for location in &indexed.locations {
                // Encoded JSON items have no contiguous raw byte range in the root.
                if location.json {
                    return Ok(None);
                }
                item_start = data_start
                    .checked_add(location.item_offset)
                    .context("indexed item offset overflow")?;
                data_start = item_start
                    .checked_add(location.data_offset)
                    .context("indexed data offset overflow")?;
            }
            let root = indexed
                .root_id
                .as_slice()
                .try_into()
                .context("invalid indexed root ID")?;
            let item = BundleOffsets {
                item_start: u64::try_from(item_start)?,
                data_start: u64::try_from(data_start)?,
                item_size: u64::try_from(target.item_size)?,
                direct_child: indexed.locations.len() == 1,
            };
            let weave = match self.root(&root).await {
                Ok(Some(offsets))
                    if item
                        .item_start
                        .checked_add(item.item_size)
                        .is_some_and(|end| end <= offsets.data_size) =>
                {
                    offsets
                        .weave
                        .filter(|(start, _)| start.checked_add(item.data_start).is_some())
                }
                Ok(_) => None,
                Err(error) => {
                    eprintln!("indexed root weave lookup failed: {error:#}");
                    None
                }
            };
            let offsets = Arc::new(DataOffsets {
                root,
                data_size: u64::try_from(indexed.data_size)?,
                item: Some(item),
                content_type: indexed.content_type,
                weave,
            });
            self.remember(*id, &offsets);
            return Ok(Some(offsets));
        }
        self.root(id).await
    }
}

fn offset_lookup_unavailable(error: &anyhow::Error) -> bool {
    use tokio_postgres::error::SqlState;
    error.is::<tokio::sync::TryAcquireError>()
        || error.is::<tokio::time::error::Elapsed>()
        || error
            .downcast_ref::<tokio_postgres::Error>()
            .and_then(tokio_postgres::Error::code)
            .is_some_and(|code| {
                matches!(
                    *code,
                    SqlState::LOCK_NOT_AVAILABLE | SqlState::QUERY_CANCELED
                )
            })
}

async fn serve_offsets(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let Ok(id) = decode_fixed::<32>(&id, "data ID") else {
        return error_response(StatusCode::BAD_REQUEST, "Must provide a valid data ID");
    };
    let _permit = match state.admission.acquire(RequestClass::Other) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let offsets = match &state.offsets {
        Some(reader) => {
            reader
                .lookup(id, false, state.gateway.config.request_timeout)
                .await
        }
        None => Ok(None),
    };
    match offsets {
        // The root transaction header triggers HTTPSIG, binding the body via Content-Digest.
        Ok(Some(offsets)) => {
            let root_id = URL_SAFE_NO_PAD.encode(offsets.root);
            let body = serde_json::to_vec(&offsets.json(&root_id))
                .expect("response contains only JSON values");
            let digest = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(&body)));
            Response::builder()
                .header("content-type", "application/json; charset=utf-8")
                .header("content-length", body.len().to_string())
                .header("cache-control", "public, max-age=30")
                .header("x-ar-io-root-transaction-id", root_id)
                .header("content-digest", digest)
                .body(Body::from(body))
                .unwrap()
        }
        Ok(None) => {
            let mut response = error_response(StatusCode::NOT_FOUND, "Offsets not found");
            response.headers_mut().insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60, must-revalidate"),
            );
            response
        }
        Err(error) if offset_lookup_unavailable(&error) => {
            let mut response = error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Offset lookup temporarily unavailable",
            );
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(error) => {
            eprintln!("indexed offset lookup failed: {error:#}");
            let mut response = error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to resolve offsets",
            );
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
    }
}

async fn serve_healthcheck(State(state): State<Arc<AppState>>) -> Response {
    let now = SystemTime::now();
    let date = match iso_utc_date(now) {
        Ok(date) => date,
        Err(error) => {
            eprintln!("healthcheck date failed: {error:#}");
            return empty_error_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let mut health = serde_json::json!({
        "status": "ok",
        "uptime": state.started_at.elapsed().as_secs_f64(),
        "date": date,
    });
    let last_indexed_at = state
        .gateway
        .bundle_indexer
        .as_ref()
        .map_or(0, |indexer| indexer.last_indexed_at());
    if state
        .gateway
        .bundle_indexer
        .as_ref()
        .is_some_and(|indexer| indexer.is_closed())
    {
        health["status"] = serde_json::json!("unhealthy");
        health["reasons"] = serde_json::json!(["Bundle indexing worker stopped."]);
    } else if let Some(seconds) = state
        .config
        .max_expected_data_item_indexing_interval_seconds
        && now
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(last_indexed_at)
            > seconds
    {
        health["status"] = serde_json::json!("unhealthy");
        health["reasons"] = serde_json::json!([format!(
            "Last data item indexed more than {seconds} seconds ago."
        )]);
    }
    json_response(&health)
}

async fn serve_peers(State(state): State<Arc<AppState>>) -> Response {
    json_response(&state.gateway.peers.snapshot())
}

pub(crate) fn iso_utc_date(now: SystemTime) -> Result<String> {
    let elapsed = now
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?;
    // Gregorian civil date from days since epoch, using 400-year eras.
    let days = elapsed.as_secs() / 86_400 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    ensure!(year <= 9999, "system clock is outside the ISO date range");
    let seconds = elapsed.as_secs() % 86_400;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60,
        elapsed.subsec_millis(),
    ))
}

fn json_response(value: &serde_json::Value) -> Response {
    let body = serde_json::to_vec(value).expect("response contains only JSON values");
    Response::builder()
        .header("content-type", "application/json; charset=utf-8")
        .header("content-length", body.len().to_string())
        .header("cache-control", "public, max-age=30")
        .body(Body::from(body))
        .unwrap()
}

async fn serve_chunk(
    State(state): State<Arc<AppState>>,
    Path(offset): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    serve_chunk_response(&state, &offset, &headers, false, &method, &uri).await
}

async fn serve_chunk_data(
    State(state): State<Arc<AppState>>,
    Path(offset): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    serve_chunk_response(&state, &offset, &headers, true, &method, &uri).await
}

async fn serve_chunk_response(
    state: &AppState,
    offset: &str,
    headers: &HeaderMap,
    raw: bool,
    method: &Method,
    uri: &Uri,
) -> Response {
    let permit = match state.admission.acquire(RequestClass::Chunk) {
        Ok(permit) => permit,
        Err(response) => return retryable_chunk_response(response),
    };
    if offset.is_empty() || !offset.bytes().all(|byte| byte.is_ascii_digit()) {
        return unmatched_response(method, uri);
    }
    let Ok(offset) = offset.parse::<u128>() else {
        return error_response(StatusCode::BAD_REQUEST, "Invalid offset");
    };
    let gateway = state.gateway.clone();
    let work =
        crate::HTTP_CACHE_LOOKUP.scope((), async move { gateway.retrieve_chunk(offset).await });
    let (result, permit) =
        match admission::run_detached(&state.admission.chunk_work, offset, permit, Box::pin(work))
            .await
        {
            Ok(result) => result,
            Err(error) => {
                return retryable_chunk_response(upstream_error_response(
                    "chunk retrieval task failed",
                    error,
                ));
            }
        };
    match result {
        Ok(Some(chunk)) => {
            let tx_id = if raw {
                state
                    .gateway
                    .chunk_tx_id(offset, &chunk.0)
                    .await
                    .unwrap_or_else(|error| {
                        eprintln!("chunk tx id lookup failed: {error:#}");
                        None
                    })
            } else {
                None
            };
            chunk_response(
                chunk,
                raw,
                tx_id.as_deref(),
                headers,
                &state.gateway.config,
                permit,
            )
            .await
            .unwrap_or_else(|error| {
                eprintln!("chunk response construction failed: {error:#}");
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
            })
        }
        Ok(None) => error_response(StatusCode::NOT_FOUND, "Not found"),
        Err(error) => retryable_chunk_response(upstream_error_response(
            "verified chunk retrieval failed",
            error,
        )),
    }
}

fn retryable_chunk_response(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert("retry-after", HeaderValue::from_static("5"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn is_arns_request(headers: &HeaderMap, config: &ServerConfig) -> bool {
    let apex = config.apex_tx_id.is_some()
        && request_host(headers).is_some_and(|host| {
            config
                .root_host(&host)
                .is_some_and(|root| root.host == host)
        });
    apex || arns_name(headers, config).is_some()
}

async fn serve_arns(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if !is_arns_request(&headers, &state.config) {
        if let Some(id) = request_sandbox_id(&headers, &state.config) {
            let _permit = match state.admission.acquire(RequestClass::Content) {
                Ok(permit) => permit,
                Err(response) => return response,
            };
            let id = URL_SAFE_NO_PAD.encode(id);
            return match blocked_response(&state.gateway, &id, None).await {
                Some(response) => response,
                None => error_response(StatusCode::NOT_FOUND, "Not found"),
            };
        }
        let identity = RequestIdentity(
            request_host(&headers)
                .as_deref()
                .and_then(|host| state.config.root_host_index(host)),
        );
        return info_response(&state, identity);
    }
    let permit = match state.admission.acquire(RequestClass::Arns) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    serve_arns_path(&state, &method, &headers, "", permit).await
}

async fn serve_raw(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let permit = match state.admission.acquire(RequestClass::Content) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    if !is_data_id_shape(&id) {
        return unmatched_response(&method, &uri);
    }
    let decoded_id = match decode_fixed::<32>(&id, "data ID") {
        Ok(decoded_id) => decoded_id,
        Err(_) => return invalid_id_response(&id),
    };
    if let Some(response) = blocked_response(&state.gateway, &id, None).await {
        return response;
    }
    if let Some(response) = sandbox_redirect(&state, &decoded_id, &uri, &headers) {
        return response;
    }
    let (verified, permit) = match retrieve_detached(&state, &id, permit).await {
        Ok(retrieved) => retrieved,
        Err(response) => return response,
    };
    if let Some(response) = blocked_response(
        &state.gateway,
        &verified.id,
        Some(verified.etag.trim_matches('"')),
    )
    .await
    {
        return response;
    }
    serve_verified_response(&state, verified, None, &method, &headers, permit)
        .await
        .unwrap_or_else(|error| {
            eprintln!("response construction failed: {error:#}");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
        })
}

// Keep admission slots until retrieval finishes, so aborted clients still warm the cache.
async fn retrieve_detached(
    state: &AppState,
    id: &str,
    permit: RequestPermit,
) -> Result<(VerifiedData, RequestPermit), Response> {
    let gateway = state.gateway.clone();
    let key = id.to_owned();
    let work = profiling::scope(
        profiling::current(),
        crate::HTTP_CACHE_LOOKUP.scope((), async move {
            measure(Stage::Retrieval, gateway.retrieve(&key)).await
        }),
    );
    match admission::run_detached(
        &state.admission.content_work,
        id.to_owned(),
        permit,
        Box::pin(work),
    )
    .await
    {
        Ok((Ok(verified), permit)) => Ok((verified, permit)),
        Ok((Err(error), _)) => Err(retrieval_error_response(id, error)),
        Err(error) => Err(upstream_error_response("retrieval task failed", error)),
    }
}

fn sandbox_redirect(
    state: &AppState,
    decoded_id: &[u8; 32],
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<Response> {
    let host = request_host(headers);
    let root = host
        .as_deref()
        .and_then(|host| state.config.root_host(host))
        .or_else(|| state.config.arns_root_hosts.first())?;
    let sandbox_host = format!("{}.{}", sandbox_name(decoded_id), root.host);
    if host.as_deref() == Some(sandbox_host.as_str()) {
        return None;
    }
    let location = format!(
        "https://{sandbox_host}{}?{}",
        uri.path(),
        uri.query().unwrap_or("")
    );
    Some(redirect_response(StatusCode::FOUND, location, headers))
}

async fn serve_path(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    uri: Uri,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let (id, manifest_path) = path.split_once('/').unwrap_or((&path, ""));
    let class = if is_data_id_shape(id) {
        RequestClass::Content
    } else if is_arns_request(&headers, &state.config) {
        RequestClass::Arns
    } else {
        RequestClass::Other
    };
    let permit = match state.admission.acquire(class) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    if matches!(class, RequestClass::Content) {
        let Ok(decoded_id) = decode_fixed::<32>(id, "data ID") else {
            return invalid_id_response(id);
        };
        if let Some(response) = sandbox_redirect(&state, &decoded_id, &uri, &headers) {
            return blocked_response(&state.gateway, id, None)
                .await
                .unwrap_or(response);
        }
        return retrieve_response(
            &state,
            id,
            manifest_path,
            manifest_path.is_empty() && !uri.path().ends_with('/'),
            uri.query(),
            None,
            &method,
            &headers,
            permit,
        )
        .await;
    }
    if !matches!(class, RequestClass::Arns) {
        return unmatched_response(&method, &uri);
    }
    serve_arns_path(&state, &method, &headers, &path, permit).await
}

async fn serve_arns_path(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
    path: &str,
    permit: RequestPermit,
) -> Response {
    if let Some(id) = &state.config.apex_tx_id
        && request_host(headers).is_some_and(|host| {
            state
                .config
                .root_host(&host)
                .is_some_and(|root| root.host == host)
        })
    {
        let mut response =
            retrieve_response(state, id, path, false, None, None, method, headers, permit).await;
        if response.status().is_success()
            || matches!(
                response.status(),
                StatusCode::NOT_MODIFIED
                    | StatusCode::BAD_REQUEST
                    | StatusCode::RANGE_NOT_SATISFIABLE
            )
        {
            response.headers_mut().insert(
                CACHE_CONTROL,
                format!(
                    "public, max-age={}, must-revalidate",
                    state.config.apex_max_age
                )
                .parse()
                .unwrap(),
            );
        }
        return response;
    }
    let Some(name) = arns_name(headers, &state.config) else {
        return error_response(StatusCode::NOT_FOUND, "Not found");
    };
    if let Some(response) = blocked_response(&state.gateway, &name, None).await {
        return response;
    }
    let resolution = match measure(
        Stage::NameResolution,
        resolve_arns(&state.gateway, &state.config, name),
    )
    .await
    {
        Ok(Some(resolution)) => resolution,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "Not found"),
        Err(error) => return upstream_error_response("ArNS resolution failed", error),
    };
    if resolution.index > usize::from(resolution.limit) {
        return error_response(StatusCode::PAYMENT_REQUIRED, "Payment Required");
    }
    let mut response = retrieve_response(
        state,
        &resolution.resolved_id,
        path,
        false,
        None,
        Some(&resolution),
        method,
        headers,
        permit,
    )
    .await;
    for (name, value) in [
        ("x-arns-name", resolution.name.as_str()),
        ("x-arns-basename", resolution.basename.as_str()),
        ("x-arns-record", resolution.record.as_str()),
        ("x-arns-resolved-id", resolution.resolved_id.as_str()),
        ("x-arns-ttl-seconds", &resolution.ttl.to_string()),
        (
            "x-arns-ant-program-id",
            state.config.arns.ant_program_id.as_str(),
        ),
        ("x-arns-ant-id", resolution.ant_id.as_str()),
        ("x-arns-resolved-at", &resolution.resolved_at.to_string()),
        ("x-arns-undername-limit", &resolution.limit.to_string()),
        ("x-arns-record-index", &resolution.index.to_string()),
    ] {
        response.headers_mut().insert(
            name,
            HeaderValue::from_str(value).expect("validated ArNS resolution header"),
        );
    }
    response
}

async fn retrieve_response(
    state: &AppState,
    id: &str,
    manifest_path: &str,
    add_trailing_slash: bool,
    query: Option<&str>,
    resolution: Option<&Resolution>,
    method: &Method,
    headers: &HeaderMap,
    permit: RequestPermit,
) -> Response {
    if let Some(response) = blocked_response(&state.gateway, id, None).await {
        return response;
    }
    let (verified, permit) = match retrieve_detached(state, id, permit).await {
        Ok(retrieved) => retrieved,
        Err(response) => return response,
    };
    if let Some(response) =
        blocked_response(&state.gateway, id, Some(verified.etag.trim_matches('"'))).await
    {
        return response;
    }
    if !is_manifest_content_type(&verified.content_type) {
        return serve_verified_response(state, verified, resolution, method, headers, permit)
            .await
            .unwrap_or_else(|error| {
                eprintln!("response construction failed: {error:#}");
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
            });
    }

    let target = resolve_manifest_content(&state.gateway, &verified, manifest_path).await;
    let target = match target {
        Ok(Some(target)) => target,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "Not found"),
        Err(error) => return upstream_error_response("manifest resolution failed", error),
    };
    if add_trailing_slash {
        let mut location = format!("/{}/", verified.id);
        if let Some(query) = query {
            location.push('?');
            location.push_str(query);
        }
        return redirect_response(StatusCode::MOVED_PERMANENTLY, location, headers);
    }
    drop(verified);

    let fallback = target.fallback;
    if let Some(response) = blocked_response(&state.gateway, &target.id, None).await {
        return response;
    }
    let (verified_target, permit) = match retrieve_detached(state, &target.id, permit).await {
        Ok(retrieved) => retrieved,
        Err(response) => return response,
    };
    if let Some(response) = blocked_response(
        &state.gateway,
        &target.id,
        Some(verified_target.etag.trim_matches('"')),
    )
    .await
    {
        return response;
    }
    let mut response =
        serve_verified_response(state, verified_target, resolution, method, headers, permit)
            .await
            .unwrap_or_else(|error| {
                eprintln!("response construction failed: {error:#}");
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
            });
    if fallback && response.status() != StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS {
        response.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60, must-revalidate"),
        );
    }
    response
}

pub(crate) async fn verified_arns_root(gateway: &Gateway, id: &str) -> Result<VerifiedData> {
    async fn retrieve(gateway: &Gateway, id: &str) -> Result<VerifiedData> {
        gateway.ensure_allowed(id, None).await?;
        let data = gateway.retrieve_reference(id).await?;
        if !data.etag.is_empty() {
            gateway
                .ensure_allowed(id, Some(data.etag.trim_matches('"')))
                .await?;
        }
        Ok(data)
    }

    let root = retrieve(gateway, id).await?;
    if !is_manifest_content_type(&root.content_type) {
        return Ok(root);
    }
    let target = resolve_manifest_content(gateway, &root, "")
        .await?
        .context("manifest root not found")?;
    drop(root);
    retrieve(gateway, &target.id).await
}

pub(crate) fn is_manifest_content_type(value: &str) -> bool {
    value.split(';').next().is_some_and(|media_type| {
        media_type
            .trim()
            .eq_ignore_ascii_case(MANIFEST_CONTENT_TYPE)
    })
}

pub(crate) async fn resolve_manifest_content(
    gateway: &Gateway,
    verified: &VerifiedData,
    path: &str,
) -> Result<Option<ManifestResolution>> {
    ensure!(
        verified.bytes.len() <= MAX_MANIFEST_BYTES,
        "manifest exceeds size limit"
    );
    ensure!(
        path.len() <= MAX_MANIFEST_PATH_BYTES,
        "manifest path exceeds size limit"
    );
    let path = path.trim_end_matches('/');
    if let Some(target) = gateway.manifest_cache.lock().get(verified, path) {
        return Ok(target);
    }
    let bytes = verified.bytes.read_all(MAX_MANIFEST_BYTES).await?;
    let parse_path = path.to_owned();
    let target = super::cpu_work(move || resolve_manifest(&bytes, &parse_path)).await?;
    gateway
        .manifest_cache
        .lock()
        .insert(verified, path, target.clone());
    Ok(target)
}

fn resolve_manifest(bytes: &[u8], path: &str) -> Result<Option<ManifestResolution>> {
    ensure!(
        bytes.len() <= MAX_MANIFEST_BYTES,
        "manifest exceeds size limit"
    );
    ensure!(
        path.len() <= MAX_MANIFEST_PATH_BYTES,
        "manifest path exceeds size limit"
    );
    let manifest: Manifest = serde_json::from_slice(bytes).context("invalid manifest JSON")?;
    ensure!(
        manifest.manifest == "arweave/paths",
        "invalid manifest type"
    );
    ensure!(
        matches!(manifest.version.as_str(), "0.1.0" | "0.2.0"),
        "unsupported manifest version"
    );

    let path = path.trim_end_matches('/');
    let mut resolved = None;
    if path.is_empty() {
        if manifest.version == "0.2.0"
            && let Some(id) = manifest_field(&manifest.index, "id", "manifest index ID")?
        {
            resolved = Some((id, false));
        }
        if resolved.is_none()
            && let Some(index_path) =
                manifest_field(&manifest.index, "path", "manifest index path")?
            && let Some(target) = manifest.paths.get(index_path)
        {
            resolved = Some((
                required_manifest_id(target, "manifest index target")?,
                false,
            ));
        }
    } else if let Some((_, target)) = manifest
        .paths
        .iter()
        .find(|(manifest_path, _)| manifest_path.trim_end_matches('/') == path)
    {
        resolved = Some((required_manifest_id(target, "manifest path target")?, false));
    }

    if resolved.is_none() && manifest.version == "0.2.0" && !manifest.fallback.is_null() {
        resolved = Some((
            required_manifest_id(&manifest.fallback, "manifest fallback")?,
            true,
        ));
    }
    let Some((id, fallback)) = resolved else {
        return Ok(None);
    };
    decode_fixed::<32>(id, "manifest target ID")?;
    Ok(Some(ManifestResolution {
        id: id.to_owned(),
        fallback,
    }))
}

fn manifest_field<'a>(
    value: &'a serde_json::Value,
    field: &str,
    label: &str,
) -> Result<Option<&'a str>> {
    value
        .get(field)
        .map(|value| {
            value
                .as_str()
                .with_context(|| format!("{label} must be a string"))
        })
        .transpose()
}

fn required_manifest_id<'a>(value: &'a serde_json::Value, label: &str) -> Result<&'a str> {
    manifest_field(value, "id", label)?.with_context(|| format!("{label} is missing an ID"))
}

fn sandbox_name(id: &[u8; 32]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut encoded = String::with_capacity(52);
    let mut buffer = 0_u16;
    let mut bits = 0_u8;
    for byte in id {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            encoded.push(ALPHABET[usize::from((buffer >> bits) & 31)] as char);
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        encoded.push(ALPHABET[usize::from((buffer << (5 - bits)) & 31)] as char);
    }
    encoded
}

/// The ID a sandbox host's label encodes, if the label is a canonical one.
fn request_sandbox_id(headers: &HeaderMap, config: &ServerConfig) -> Option<[u8; 32]> {
    let host = request_host(headers)?;
    let root = config.root_host(&host)?;
    let label = host.strip_suffix(&root.host)?.strip_suffix('.')?;
    let label = label.split('.').next()?;
    if label.len() != 52 {
        return None;
    }
    let mut id = [0_u8; 32];
    let (mut buffer, mut bits, mut written) = (0_u16, 0_u8, 0);
    for byte in label.bytes() {
        let value = match byte {
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            id[written] = (buffer >> bits) as u8;
            written += 1;
            buffer &= (1 << bits) - 1;
        }
    }
    // Nonzero trailing bits would map a second label onto the same ID.
    (buffer == 0).then_some(id)
}

fn redirect_response(status: StatusCode, location: String, headers: &HeaderMap) -> Response {
    let content_type = redirect_content_type(headers);
    let reason = status.canonical_reason().unwrap_or_default();
    let body = match content_type {
        Some("text/plain") => format!("{reason}. Redirecting to {location}"),
        Some("text/html") => format!("<p>{reason}. Redirecting to {}</p>", escape_html(&location)),
        _ => String::new(),
    };
    let mut builder = Response::builder()
        .status(status)
        .header("location", location)
        .header("vary", "Accept")
        .header("content-length", body.len().to_string());
    if let Some(content_type) = content_type {
        builder = builder.header("content-type", format!("{content_type}; charset=utf-8"));
    }
    builder.body(Body::from(body)).unwrap()
}

fn redirect_content_type(headers: &HeaderMap) -> Option<&'static str> {
    use std::cmp::Reverse;
    if !headers.contains_key("accept") {
        return Some("text/plain");
    }
    let mut selected = None;
    for (offer_index, offer) in ["text/plain", "text/html"].into_iter().enumerate() {
        let mut priority = None;
        for (index, range) in headers
            .get_all("accept")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .enumerate()
        {
            let mut parts = range.split(';');
            let media_type = parts.next().unwrap_or_default().trim();
            let specificity = if media_type.eq_ignore_ascii_case(offer) {
                2
            } else if media_type.eq_ignore_ascii_case("text/*") {
                1
            } else if media_type == "*/*" {
                0
            } else {
                continue;
            };
            let mut quality = 1.0_f32;
            let mut supported = true;
            if let Some(parameter) = parts.next() {
                if let Some((name, value)) = parameter.split_once('=')
                    && name.trim().eq_ignore_ascii_case("q")
                {
                    quality = value
                        .trim()
                        .parse()
                        .ok()
                        .filter(|q| (0.0..=1.0).contains(q))
                        .unwrap_or(0.0);
                } else {
                    supported = false;
                }
            }
            if supported {
                let rank = (specificity, quality, Reverse(index));
                if priority.is_none_or(|current| rank > current) {
                    priority = Some(rank);
                }
            }
        }
        if let Some((specificity, quality, order)) = priority
            && quality > 0.0
        {
            let rank = (quality, specificity, order, Reverse(offer_index));
            if selected.is_none_or(|(current, _)| rank > current) {
                selected = Some((rank, offer));
            }
        }
    }
    selected.map(|(_, offer)| offer)
}

impl ArnsResolver {
    pub(crate) fn new(rpc_url: &str, arns_program: &str, ant_program: &str) -> Result<Self> {
        let solana_rpc_url = Url::parse(rpc_url).context("invalid SOLANA_RPC_URL")?;
        ensure!(
            matches!(solana_rpc_url.scheme(), "http" | "https"),
            "SOLANA_RPC_URL must use HTTP or HTTPS"
        );
        decode_pubkey(arns_program, "ArNS program ID")?;
        decode_pubkey(ant_program, "ANT program ID")?;
        Ok(Self {
            solana_rpc_url,
            arns_program_id: arns_program.to_owned(),
            ant_program_id: ant_program.to_owned(),
            arns_cache: Default::default(),
            arns_flights: Default::default(),
        })
    }

    pub(crate) async fn resolve(
        &self,
        gateway: &Gateway,
        name: String,
    ) -> Result<Option<Arc<Resolution>>> {
        let resolution = resolve_arns_cached(gateway, self, name).await?;
        if let Some(record) = &resolution {
            ensure!(
                record.index <= usize::from(record.limit),
                "ArNS undername exceeds record limit"
            );
        }
        Ok(resolution)
    }
}

pub(crate) async fn resolve_arns(
    gateway: &Gateway,
    config: &ServerConfig,
    name: String,
) -> Result<Option<Arc<Resolution>>> {
    resolve_arns_cached(gateway, &config.arns, name).await
}

async fn resolve_arns_cached(
    gateway: &Gateway,
    config: &ArnsResolver,
    name: String,
) -> Result<Option<Arc<Resolution>>> {
    if let Some(resolution) = config.arns_cache.lock().get(&name) {
        return Ok(Some(resolution));
    }
    let cache = config.arns_cache.clone();
    let gateway = gateway.clone();
    let rpc_url = config.solana_rpc_url.clone();
    let arns_program = config.arns_program_id.clone();
    let ant_program = config.ant_program_id.clone();
    crate::shared::run(&config.arns_flights, name.clone(), async move {
        if let Some(resolution) = cache.lock().get(&name) {
            return Ok(Some(resolution));
        }
        let resolution = resolve_arns_uncached(
            &gateway,
            &rpc_url,
            &arns_program,
            &ant_program,
            &cache,
            name,
        )
        .await
        .map_err(super::RetrievalFailure::from)?
        .map(Arc::new);
        if let Some(resolution) = &resolution {
            cache.lock().insert(resolution.clone());
        }
        Ok(resolution)
    })
    .await
    .map_err(Into::into)
}

async fn resolve_arns_uncached(
    gateway: &Gateway,
    rpc_url: &Url,
    arns_program: &str,
    ant_program: &str,
    cache: &Mutex<ArnsCache>,
    name: String,
) -> Result<Option<Resolution>> {
    let started_at = StreamInstant::now();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?;
    let (basename, undername) = split_arns_name(&name)?;

    let name_hash: [u8; 32] = Sha256::digest(basename.as_bytes()).into();
    let (arns_address, arns_bump) = derive_pda(
        arns_program,
        &[ARNS_RECORD_SEED, name_hash.as_slice()],
        "ArNS record",
    )?;
    let Some(arns_bytes) = account_info(gateway, rpc_url, &arns_address, arns_program).await?
    else {
        return Ok(None);
    };
    let arns = decode_arns_record(&arns_bytes)?;
    ensure!(arns.name == basename, "ArNS account name mismatch");
    ensure!(arns.bump == arns_bump, "ArNS record bump mismatch");

    let lease_remaining = if let Some(end_timestamp) = arns.end_timestamp {
        let remaining = arns_lease_remaining(
            end_timestamp,
            arns_grace_period(gateway, rpc_url, arns_program, cache).await?,
            now,
        )?;
        if remaining.is_zero() {
            return Ok(None);
        }
        Some(remaining)
    } else {
        None
    };

    let (index, record) = if undername == "@" {
        let undername_hash: [u8; 32] = Sha256::digest(b"@").into();
        let (ant_address, ant_bump) = derive_pda(
            ant_program,
            &[
                ANT_RECORD_SEED,
                arns.ant.as_slice(),
                undername_hash.as_slice(),
            ],
            "ANT record",
        )?;
        let Some(ant_bytes) = account_info(gateway, rpc_url, &ant_address, ant_program).await?
        else {
            return Ok(None);
        };
        let record = decode_ant_record(&ant_bytes, &arns.ant)?;
        ensure!(record.bump == ant_bump, "ANT record bump mismatch");
        ensure!(record.undername == "@", "ANT root record mismatch");
        (0, record)
    } else {
        let Some(selected) =
            ant_undername(gateway, rpc_url, ant_program, &arns.ant, &undername).await?
        else {
            return Ok(None);
        };
        selected
    };
    ensure!(
        record.target_protocol == 0,
        "ANT record does not target Arweave"
    );
    decode_fixed::<32>(&record.target, "resolved data ID")?;
    let ttl = Duration::from_secs(u64::from(record.ttl));
    let lifetime = lease_remaining.map_or(ttl, |remaining| remaining.min(ttl));

    Ok(Some(Resolution {
        name,
        basename,
        record: undername,
        resolved_id: record.target,
        ttl: record.ttl,
        ant_id: bs58::encode(arns.ant).into_string(),
        limit: arns.undername_limit,
        index,
        resolved_at: now.as_millis(),
        expires_at: started_at + lifetime,
    }))
}

async fn arns_grace_period(
    gateway: &Gateway,
    rpc_url: &Url,
    arns_program: &str,
    cache: &Mutex<ArnsCache>,
) -> Result<i64> {
    if let Some((expires_at, grace_period)) = cache.lock().grace_period
        && expires_at > StreamInstant::now()
    {
        return Ok(grace_period);
    }
    let (address, expected_bump) = derive_pda(arns_program, &[ARNS_CONFIG_SEED], "ArNS config")?;
    let bytes = account_info(gateway, rpc_url, &address, arns_program)
        .await?
        .context("ArNS config account is missing")?;
    let (grace_period, bump) = decode_arns_config(&bytes)?;
    ensure!(bump == expected_bump, "ArNS config bump mismatch");
    cache.lock().grace_period = Some((StreamInstant::now() + ARNS_CONFIG_TTL, grace_period));
    Ok(grace_period)
}
fn arns_lease_remaining(end_timestamp: i64, grace_period: i64, now: Duration) -> Result<Duration> {
    let expires_at = end_timestamp
        .checked_add(grace_period)
        .context("ArNS lease expiry overflow")?;
    if i64::try_from(now.as_secs()).context("system time is too large")? >= expires_at {
        return Ok(Duration::ZERO);
    }
    Ok(Duration::from_secs(expires_at as u64).saturating_sub(now))
}

fn solana_request_error(error: anyhow::Error) -> anyhow::Error {
    match error.downcast::<reqwest::Error>() {
        Ok(error) => anyhow::Error::new(error.without_url()).context("Solana RPC request failed"),
        Err(_) => anyhow::anyhow!("Solana RPC request failed"),
    }
}

async fn account_info(
    gateway: &Gateway,
    rpc_url: &Url,
    address: &str,
    program_id: &str,
) -> Result<Option<Vec<u8>>> {
    let response: SolanaRpcResponse<AccountInfoResult> = gateway
        .request_json(
            gateway
                .client
                .post(rpc_url.clone())
                .json(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getAccountInfo",
                    "params": [address, {
                        "commitment": "finalized",
                        "encoding": "base64"
                    }]
                })),
        )
        .await
        .map_err(solana_request_error)?;
    let Some(account) = response.into_result()?.value else {
        return Ok(None);
    };
    decode_program_account(account, program_id).map(Some)
}

async fn ant_undername(
    gateway: &Gateway,
    rpc_url: &Url,
    program_id: &str,
    mint: &[u8; 32],
    undername: &str,
) -> Result<Option<(usize, AntRecord)>> {
    // ponytail: one bounded per-ANT scan; index only if measured RPC cost warrants it.
    let response: SolanaRpcResponse<Vec<ProgramAccount>> = gateway
        .request_json(
            gateway
                .client
                .post(rpc_url.clone())
                .json(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getProgramAccounts",
                    "params": [program_id, {
                        "commitment": "finalized",
                        "encoding": "base64",
                        "filters": [
                            {"memcmp": {
                                "offset": 0,
                                "bytes": bs58::encode(ANT_RECORD_DISCRIMINATOR).into_string(),
                                "encoding": "base58"
                            }},
                            {"memcmp": {
                                "offset": 8,
                                "bytes": bs58::encode(mint).into_string(),
                                "encoding": "base58"
                            }}
                        ]
                    }]
                })),
        )
        .await
        .map_err(solana_request_error)?;
    select_ant_record(response.into_result()?, program_id, mint, undername)
}

fn decode_program_account(account: SolanaAccount, program_id: &str) -> Result<Vec<u8>> {
    ensure!(account.owner == program_id, "Solana account owner mismatch");
    ensure!(!account.executable, "Solana data account is executable");
    ensure!(
        account.data[1] == "base64",
        "unexpected Solana account encoding"
    );
    ensure!(
        account.space <= MAX_SOLANA_ACCOUNT_BYTES
            && account.data[0].len() <= MAX_SOLANA_ACCOUNT_BYTES.div_ceil(3) * 4,
        "Solana account exceeds size limit"
    );
    let data = STANDARD
        .decode(&account.data[0])
        .context("invalid Solana account base64")?;
    ensure!(data.len() == account.space, "Solana account size mismatch");
    Ok(data)
}
fn decode_arns_config(bytes: &[u8]) -> Result<(i64, u8)> {
    let mut cursor = 0;
    ensure!(
        take(bytes, &mut cursor, 8, "ArNS config discriminator")? == ARNS_CONFIG_DISCRIMINATOR,
        "invalid ArNS config discriminator"
    );
    take(bytes, &mut cursor, 96, "ArNS config addresses")?;
    let grace_period = read_i64(bytes, &mut cursor, "ArNS grace period")?;
    ensure!(grace_period >= 0, "invalid ArNS grace period");
    read_i64(bytes, &mut cursor, "ArNS return auction duration")?;
    read_u8(bytes, &mut cursor, "ArNS maximum lease length")?;
    read_u64(bytes, &mut cursor, "ArNS registered name count")?;
    read_i64(bytes, &mut cursor, "ArNS next record prune time")?;
    read_i64(bytes, &mut cursor, "ArNS next returned-name prune time")?;
    ensure!(
        read_u8(bytes, &mut cursor, "ArNS migration flag")? <= 1,
        "invalid ArNS migration flag"
    );
    take(bytes, &mut cursor, 32, "ArNS migration authority")?;
    let bump = read_u8(bytes, &mut cursor, "ArNS config bump")?;
    ensure!(
        take(bytes, &mut cursor, 3, "ArNS config schema version")? == [1, 0, 0],
        "unsupported ArNS config schema version"
    );
    ensure!(
        bytes[cursor..].iter().all(|byte| *byte == 0),
        "ArNS config contains trailing data"
    );
    Ok((grace_period, bump))
}

fn derive_pda(program_id: &str, seeds: &[&[u8]], label: &str) -> Result<(String, u8)> {
    let program_id = Pubkey::new_from_array(decode_pubkey(program_id, "Solana program ID")?);
    let (address, bump) = Pubkey::try_find_program_address(seeds, &program_id)
        .with_context(|| format!("failed to derive {label} PDA"))?;
    Ok((address.to_string(), bump))
}

fn decode_arns_record(bytes: &[u8]) -> Result<ArnsRecord<'_>> {
    let mut cursor = 0;
    ensure!(
        take(bytes, &mut cursor, 8, "ArNS discriminator")? == ARNS_RECORD_DISCRIMINATOR,
        "invalid ArNS record discriminator"
    );
    let name_hash = take(bytes, &mut cursor, 32, "ArNS name hash")?;
    take(bytes, &mut cursor, 32, "ArNS owner")?;
    let ant: [u8; 32] = take(bytes, &mut cursor, 32, "ArNS ANT ID")?
        .try_into()
        .unwrap();
    let purchase_type = read_u8(bytes, &mut cursor, "ArNS purchase type")?;
    read_i64(bytes, &mut cursor, "ArNS start timestamp")?;
    let end_timestamp = read_option_i64(bytes, &mut cursor, "ArNS end timestamp")?;
    ensure!(
        matches!((purchase_type, end_timestamp), (0, Some(_)) | (1, None)),
        "invalid ArNS purchase type or end timestamp"
    );
    let undername_limit = read_u16(bytes, &mut cursor, "ArNS undername limit")?;
    read_u64(bytes, &mut cursor, "ArNS purchase price")?;
    let bump = read_u8(bytes, &mut cursor, "ArNS bump")?;
    let name = read_string(bytes, &mut cursor, 64, "ArNS name")?;
    ensure!(
        Sha256::digest(name.as_bytes()).as_slice() == name_hash,
        "ArNS name hash mismatch"
    );
    ensure!(
        take(bytes, &mut cursor, 3, "ArNS schema version")? == [1, 0, 0],
        "unsupported ArNS schema version"
    );
    // Anchor updates leave unused bytes from the previous serialization intact.
    Ok(ArnsRecord {
        name,
        ant,
        undername_limit,
        end_timestamp,
        bump,
    })
}

fn decode_ant_record(bytes: &[u8], expected_mint: &[u8; 32]) -> Result<AntRecord> {
    let mut cursor = 0;
    ensure!(
        take(bytes, &mut cursor, 8, "ANT discriminator")? == ANT_RECORD_DISCRIMINATOR,
        "invalid ANT record discriminator"
    );
    ensure!(
        take(bytes, &mut cursor, 32, "ANT mint")? == expected_mint,
        "ANT mint mismatch"
    );
    let undername = read_string(bytes, &mut cursor, 64, "ANT undername")?.to_owned();
    let target = read_string(bytes, &mut cursor, 128, "ANT target")?.to_owned();
    let target_protocol = read_u8(bytes, &mut cursor, "ANT target protocol")?;
    let ttl = read_u32(bytes, &mut cursor, "ANT TTL")?;
    let priority = read_option_u32(bytes, &mut cursor, "ANT priority")?;
    read_option_bytes32(bytes, &mut cursor, "ANT owner")?;
    take(bytes, &mut cursor, 32, "ANT reconciled owner")?;
    let bump = read_u8(bytes, &mut cursor, "ANT bump")?;
    ensure!(
        take(bytes, &mut cursor, 3, "ANT schema version")? == [1, 0, 0],
        "unsupported ANT schema version"
    );
    // Anchor updates leave unused bytes from the previous serialization intact.
    Ok(AntRecord {
        undername,
        target,
        target_protocol,
        ttl,
        priority,
        bump,
    })
}

fn select_ant_record(
    accounts: Vec<ProgramAccount>,
    program_id: &str,
    mint: &[u8; 32],
    undername: &str,
) -> Result<Option<(usize, AntRecord)>> {
    ensure!(
        accounts.len() <= MAX_ANT_RECORDS,
        "ANT record count exceeds limit"
    );
    let program = Pubkey::new_from_array(decode_pubkey(program_id, "ANT program ID")?);
    let mut addresses = HashSet::with_capacity(accounts.len());
    let mut records = Vec::with_capacity(accounts.len());
    for account in accounts {
        let address = decode_pubkey(&account.pubkey, "ANT record address")?;
        let data = decode_program_account(account.account, program_id)?;
        let mut record = decode_ant_record(&data, mint)?;
        record.undername.make_ascii_lowercase();
        if record.undername != "@" {
            split_arns_name(&format!("{}_x", record.undername))?;
        }
        let hash: [u8; 32] = Sha256::digest(record.undername.as_bytes()).into();
        let (expected, bump) =
            Pubkey::try_find_program_address(&[ANT_RECORD_SEED, mint, &hash], &program)
                .context("failed to derive ANT record PDA")?;
        ensure!(
            expected.to_bytes() == address && bump == record.bump,
            "ANT record PDA mismatch"
        );
        ensure!(addresses.insert(address), "duplicate ANT record");
        records.push(record);
    }
    records.sort_unstable_by(|a, b| {
        (
            a.undername != "@",
            a.priority.is_none(),
            a.priority,
            &a.undername,
        )
            .cmp(&(
                b.undername != "@",
                b.priority.is_none(),
                b.priority,
                &b.undername,
            ))
    });
    // Without the root, the first undername would incorrectly occupy the free slot.
    ensure!(
        records.first().is_none_or(|record| record.undername == "@"),
        "ANT response is missing root record"
    );
    Ok(records
        .into_iter()
        .enumerate()
        .find(|(_, record)| record.undername == undername))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ByteRangeError {
    Malformed,
    Unsatisfiable,
}

fn uses_byte_range(headers: &HeaderMap) -> bool {
    headers.get("range").is_some_and(|value| {
        value.to_str().map_or(true, |value| {
            value.split_once('=').is_none_or(|(unit, _)| {
                unit.trim().is_empty() || unit.trim().eq_ignore_ascii_case("bytes")
            })
        })
    })
}

fn parse_byte_ranges(
    value: &str,
    total: usize,
) -> std::result::Result<Vec<(usize, usize)>, ByteRangeError> {
    if value.len() > MAX_RANGE_HEADER_BYTES {
        return Err(ByteRangeError::Malformed);
    }
    let (unit, value) = value.split_once('=').ok_or(ByteRangeError::Malformed)?;
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Err(ByteRangeError::Malformed);
    }
    let mut ranges = Vec::new();
    for (index, value) in value.split(',').enumerate() {
        if index == MAX_BYTE_RANGES {
            return Err(ByteRangeError::Unsatisfiable);
        }
        match parse_byte_range(value.trim(), total) {
            Ok(range) => ranges.push(range),
            Err(ByteRangeError::Unsatisfiable) => {}
            Err(error) => return Err(error),
        }
    }
    if ranges.is_empty() {
        return Err(ByteRangeError::Unsatisfiable);
    }
    Ok(ranges)
}

fn parse_byte_range(
    value: &str,
    total: usize,
) -> std::result::Result<(usize, usize), ByteRangeError> {
    let Some((start, end)) = value.split_once('-') else {
        return Err(ByteRangeError::Malformed);
    };

    if start.is_empty() {
        let suffix = end
            .parse::<usize>()
            .map_err(|_| ByteRangeError::Malformed)?;
        if suffix == 0 || total == 0 {
            return Err(ByteRangeError::Unsatisfiable);
        }
        return Ok((total.saturating_sub(suffix), total - 1));
    }

    let start = start
        .parse::<usize>()
        .map_err(|_| ByteRangeError::Malformed)?;
    let end = if end.is_empty() {
        total.saturating_sub(1)
    } else {
        end.parse::<usize>()
            .map_err(|_| ByteRangeError::Malformed)?
    };
    if total == 0 || start >= total || start > end {
        return Err(ByteRangeError::Unsatisfiable);
    }
    Ok((start, end.min(total - 1)))
}

fn multipart_content(
    content: &Content,
    ranges: &[(usize, usize)],
    content_type: &str,
    boundary: &str,
    head: bool,
) -> Result<(Vec<Content>, usize)> {
    HeaderValue::from_str(content_type).context("invalid multipart content type")?;
    let mut parts = if head {
        Vec::new()
    } else {
        Vec::with_capacity(ranges.len() * 2 + 1)
    };
    let mut length = 0_usize;
    let total = content.len();
    for (index, &(start, end)) in ranges.iter().enumerate() {
        let separator = if index == 0 { "" } else { "\r\n" };
        let header = format!(
            "{separator}--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {start}-{end}/{total}\r\n\r\n"
        );
        length = length
            .checked_add(header.len())
            .and_then(|length| length.checked_add(end - start + 1))
            .context("multipart response length overflow")?;
        if !head {
            parts.push(header.into_bytes().into());
            parts.push(content.slice(start..end + 1)?);
        }
    }
    let closing = format!("\r\n--{boundary}--\r\n");
    length = length
        .checked_add(closing.len())
        .context("multipart response length overflow")?;
    if !head {
        parts.push(closing.into_bytes().into());
    }
    Ok((parts, length))
}

struct SequentialReader {
    reader: Option<ContentReader>,
    remaining: std::vec::IntoIter<Content>,
    opening: Option<Pin<Box<dyn Future<Output = Result<ContentReader>> + Send>>>,
}

impl AsyncRead for SequentialReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(opening) = &mut this.opening {
                let reader = match opening.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(reader) => reader,
                };
                this.opening = None;
                match reader {
                    Ok(reader) => this.reader = Some(reader),
                    Err(error) => return Poll::Ready(Err(io::Error::other(error))),
                }
            }
            if let Some(reader) = &mut this.reader {
                let filled = output.filled().len();
                match Pin::new(reader).poll_read(cx, output) {
                    Poll::Ready(Ok(())) if output.filled().len() == filled => {
                        this.reader = None;
                    }
                    result => return result,
                }
            }
            let Some(content) = this.remaining.next() else {
                return Poll::Ready(Ok(()));
            };
            // Open one verified slice at a time; dropping the reader also drops unopened slices.
            this.opening = Some(Box::pin(async move { content.reader().await }));
        }
    }
}

struct ResponseStreamState {
    resources: Option<(SequentialReader, RequestPermit)>,
    expires_at: StreamInstant,
    total_deadline: StreamInstant,
    waker: Option<Waker>,
}

struct ResponseReader {
    state: Arc<Mutex<ResponseStreamState>>,
    idle_timeout: Duration,
    watchdog: JoinHandle<()>,
    profile: Option<Arc<Profile>>,
}

impl AsyncRead for ResponseReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = self.state.lock();
        let now = StreamInstant::now();
        if now >= state.expires_at {
            state.resources.take();
        }
        let Some((reader, _permit)) = &mut state.resources else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "verified response stream timed out",
            )));
        };
        let filled = buf.filled().len();
        let result = Pin::new(reader).poll_read(cx, buf);
        if let Some(profile) = &self.profile {
            match &result {
                Poll::Ready(Ok(())) if buf.filled().len() == filled => profile.finish("complete"),
                Poll::Ready(Err(_)) => profile.finish("failed"),
                _ => {}
            }
        }
        if result.is_pending() {
            state.waker = Some(cx.waker().clone());
        } else {
            state.waker = None;
            if buf.filled().len() > filled {
                // Idle measures body-read progress under backpressure, not remote acknowledgements.
                state.expires_at = now
                    .checked_add(self.idle_timeout)
                    .unwrap_or(state.total_deadline)
                    .min(state.total_deadline);
            }
        }
        result
    }
}

impl Drop for ResponseReader {
    fn drop(&mut self) {
        self.watchdog.abort();
    }
}

async fn content_body(content: Content, limits: &Config, permit: RequestPermit) -> Result<Body> {
    if content.is_empty() {
        return Ok(Body::empty());
    }
    response_body(content, Vec::new().into_iter(), limits, permit).await
}

async fn response_body(
    content: Content,
    remaining: std::vec::IntoIter<Content>,
    limits: &Config,
    permit: RequestPermit,
) -> Result<Body> {
    let now = StreamInstant::now();
    let total_deadline = now
        .checked_add(limits.stream_timeout)
        .context("stream timeout exceeds clock range")?;
    let expires_at = now
        .checked_add(limits.stream_idle_timeout)
        .unwrap_or(total_deadline)
        .min(total_deadline);
    let reader = tokio::time::timeout_at(expires_at, content.reader())
        .await
        .context("opening verified content timed out")??;
    let state = Arc::new(Mutex::new(ResponseStreamState {
        resources: Some((
            SequentialReader {
                reader: Some(reader),
                remaining,
                opening: None,
            },
            permit,
        )),
        expires_at,
        total_deadline,
        waker: None,
    }));
    let weak = Arc::downgrade(&state);
    // ponytail: a watchdog is necessary because a stalled client may stop polling the body.
    let watchdog = tokio::spawn(async move {
        let mut expires_at = expires_at;
        loop {
            sleep_until(expires_at).await;
            let Some(state) = weak.upgrade() else {
                return;
            };
            let waker = {
                let mut state = state.lock();
                if StreamInstant::now() < state.expires_at {
                    expires_at = state.expires_at;
                    continue;
                }
                state.resources.take();
                state.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
            return;
        }
    });
    Ok(Body::from_stream(ReaderStream::with_capacity(
        ResponseReader {
            state,
            idle_timeout: limits.stream_idle_timeout,
            watchdog,
            // Streaming sources retain only a weak profile after the handler returns.
            profile: profiling::current().filter(|p| p.is_http()),
        },
        RESPONSE_CHUNK_BYTES,
    )))
}

/// The Content-Encoding to declare for a body tagged `tagged`: a single coding
/// clients can decode, dropped when the body's leading bytes rule it out.
async fn served_content_encoding(tagged: &str, body: &Content) -> Result<Option<&'static str>> {
    let (coding, magic): (&'static str, &[u8]) = match tagged.trim().to_ascii_lowercase().as_str() {
        "gzip" => ("gzip", &[0x1f, 0x8b]),
        "zstd" => ("zstd", &[0x28, 0xb5, 0x2f, 0xfd]),
        "br" => ("br", &[]),
        "deflate" => ("deflate", &[]),
        _ => return Ok(None),
    };
    let head = body.read_at(0, body.len().min(magic.len())).await?;
    Ok((head[..] == magic[..head.len()]).then_some(coding))
}

async fn serve_verified_response(
    state: &AppState,
    verified: VerifiedData,
    resolution: Option<&Resolution>,
    method: &Method,
    headers: &HeaderMap,
    permit: RequestPermit,
) -> Result<Response> {
    let limits = &state.gateway.config;
    let offsets = if let Some(reader) = &state.offsets
        && verified.block_hash.is_some()
    {
        let id = decode_fixed::<32>(&verified.id, "verified data ID")?;
        let direct = matches!(&verified.indexing_root,
            Some(crate::IndexingRoot::Complete(root)) if root.data.id == verified.id);
        if direct && !verified.stable_anchor {
            None
        } else {
            match measure(
                Stage::OffsetHeaders,
                reader.lookup(
                    id,
                    direct,
                    limits.request_timeout.min(Duration::from_millis(500)),
                ),
            )
            .await
            {
                Ok(offsets) => offsets.filter(|offsets| {
                    u128::from(offsets.data_size) == verified.content_length as u128
                }),
                Err(error) if offset_lookup_unavailable(&error) => None,
                Err(error) => {
                    eprintln!("response offset lookup failed: {error:#}");
                    None
                }
            }
        }
    } else {
        None
    };
    let mut response = measure(
        Stage::ResponseBuild,
        verified_response(verified, resolution, method, headers, limits, permit),
    )
    .await?;
    if let Some(offsets) = offsets {
        offsets.add_headers(response.headers_mut());
    }
    Ok(response)
}

async fn verified_response(
    verified: VerifiedData,
    resolution: Option<&Resolution>,
    method: &Method,
    request_headers: &HeaderMap,
    limits: &Config,
    permit: RequestPermit,
) -> Result<Response> {
    let head = *method == Method::HEAD;
    ensure!(
        verified.bytes.len() == verified.content_length,
        "verified content length mismatch"
    );
    let digest = verified
        .etag
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .context("verified ETag is malformed")?;
    let digest_bytes = URL_SAFE_NO_PAD
        .decode(digest)
        .context("verified ETag digest is malformed")?;
    ensure!(
        digest_bytes.len() == 32,
        "verified digest has the wrong size"
    );
    let content_digest = format!("sha-256=:{}:", STANDARD.encode(digest_bytes));
    // A re-pointed name serving identical bytes must not revalidate as 304.
    let etag = match resolution {
        Some(resolution) => format!("\"{digest}.{}\"", resolution.resolved_id),
        None => verified.etag.clone(),
    };
    let range_header = request_headers
        .get("range")
        .filter(|_| {
            request_headers
                .get("if-range")
                .is_none_or(|value| value.as_bytes() == etag.as_bytes())
        })
        .filter(|_| uses_byte_range(request_headers));
    let mut builder = Response::builder()
        .header("accept-ranges", "bytes")
        .header("etag", etag.as_str())
        .header(
            if range_header.is_some() {
                "repr-digest"
            } else {
                "content-digest"
            },
            content_digest,
        )
        .header("x-ar-io-data-id", verified.id.as_str())
        .header("x-ar-io-digest", digest)
        .header(
            "x-ar-io-stable",
            if verified.stable_anchor {
                "true"
            } else {
                "false"
            },
        )
        .header("x-ar-io-verified", "true")
        .header("x-ar-io-trusted", "true")
        .header("x-cache", if verified.cache_hit { "HIT" } else { "MISS" })
        .header("x-ar-io-hops", "1");
    if let Some(resolution) = resolution {
        builder = builder.header(
            "cache-control",
            format!(
                "public, max-age={}",
                resolution
                    .expires_at
                    .saturating_duration_since(StreamInstant::now())
                    .as_secs()
            ),
        );
    } else {
        let visibility = if verified.content_length > 100 * 1024 * 1024 {
            "private"
        } else {
            "public"
        };
        // Upstream's stable and unstable-trusted tiers.
        let max_age = if verified.stable_anchor {
            "max-age=2592000, immutable"
        } else {
            "max-age=43200"
        };
        builder = builder.header("cache-control", format!("{visibility}, {max_age}"));
    }

    let range = range_header
        .map(|value| {
            value
                .to_str()
                .map_err(|_| ByteRangeError::Malformed)
                .and_then(|value| parse_byte_ranges(value, verified.content_length))
        })
        .transpose();
    let range = match range {
        Ok(range) => range,
        Err(error) => {
            let (status, message) = match error {
                ByteRangeError::Malformed => (StatusCode::BAD_REQUEST, "Malformed 'range' header"),
                ByteRangeError::Unsatisfiable => {
                    builder = builder.header(
                        "content-range",
                        format!("bytes */{}", verified.content_length),
                    );
                    (StatusCode::RANGE_NOT_SATISFIABLE, "Range not satisfiable")
                }
            };
            return builder
                .status(status)
                .header("content-type", "text/plain; charset=utf-8")
                .header("content-length", message.len().to_string())
                .body(if head {
                    Body::empty()
                } else {
                    Body::from(message)
                })
                .context("failed to construct range error response");
        }
    };

    if request_headers
        .get("if-none-match")
        .is_some_and(|value| value.as_bytes() == etag.as_bytes())
    {
        return builder
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .context("failed to construct not-modified response");
    }
    if let Some(tagged) = verified.content_encoding.as_deref()
        && let Some(encoding) = served_content_encoding(tagged, &verified.bytes).await?
    {
        builder = builder.header("content-encoding", encoding);
    }
    if let Some(ranges) = &range
        && ranges.len() > 1
    {
        let boundary = format!("ar-io-{digest}");
        let (parts, content_length) = multipart_content(
            &verified.bytes,
            ranges,
            &verified.content_type,
            &boundary,
            head,
        )?;
        let body = if head {
            Body::empty()
        } else {
            let mut parts = parts.into_iter();
            let first = parts.next().context("multipart response has no parts")?;
            response_body(first, parts, limits, permit).await?
        };
        // Preserve Node's encoded multipart wire contract.
        return builder
            .status(StatusCode::PARTIAL_CONTENT)
            .header(
                "content-type",
                format!("multipart/byteranges; boundary={boundary}"),
            )
            .header("content-length", content_length.to_string())
            .body(body)
            .context("failed to construct multipart response");
    }
    let content_type = super::response_content_type(verified.content_type);

    match range {
        Some(ranges) => {
            let (start, end) = ranges[0];
            let content_length = end - start + 1;
            builder
                .status(StatusCode::PARTIAL_CONTENT)
                .header("content-type", content_type.as_str())
                .header("content-length", content_length.to_string())
                .header(
                    "content-range",
                    format!("bytes {start}-{end}/{}", verified.content_length),
                )
                .body(if head {
                    Body::empty()
                } else {
                    content_body(verified.bytes.slice(start..end + 1)?, limits, permit).await?
                })
                .context("failed to construct partial response")
        }
        None => builder
            .status(StatusCode::OK)
            .header("content-type", content_type.as_str())
            .header("content-length", verified.content_length.to_string())
            .body(if head {
                Body::empty()
            } else {
                content_body(verified.bytes, limits, permit).await?
            })
            .context("failed to construct HTTP response"),
    }
}

async fn chunk_response(
    chunk: (Arc<VerifiedChunk>, bool),
    raw: bool,
    tx_id: Option<&str>,
    request_headers: &HeaderMap,
    limits: &Config,
    permit: RequestPermit,
) -> Result<Response> {
    let (chunk, cache_hit) = chunk;
    let VerifiedChunk {
        bytes,
        chunk,
        data_path,
        tx_path,
        data_root,
        data_size,
        start_offset,
        relative_start_offset,
        read_offset,
        tx_start_offset,
        source_host,
    } = chunk.as_ref();
    let body = if raw {
        bytes.clone()
    } else {
        serde_json::to_vec(&ChunkJsonResponse {
            chunk: &chunk,
            data_path: &data_path,
            tx_path: &tx_path,
            packing: "unpacked",
        })
        .context("failed to encode chunk response")?
        .into()
    };
    let digest: [u8; 32] = Sha256::digest(
        body.memory_bytes()
            .context("chunk response is not memory-backed")?,
    )
    .into();
    let digest_url = URL_SAFE_NO_PAD.encode(digest);
    let etag = format!("\"{digest_url}\"");
    let content_type = if raw {
        "application/octet-stream"
    } else {
        "application/json; charset=utf-8"
    };
    let mut builder = Response::builder()
        .header("etag", etag.as_str())
        .header(
            "content-digest",
            format!("sha-256=:{}:", STANDARD.encode(digest)),
        )
        .header("x-ar-io-chunk-source-type", "arweave-network")
        .header("x-ar-io-chunk-host", source_host)
        .header("x-cache", if cache_hit { "HIT" } else { "MISS" });
    if raw {
        builder = builder
            .header("x-arweave-chunk-data-path", data_path)
            .header("x-arweave-chunk-data-root", data_root)
            .header("x-arweave-chunk-start-offset", start_offset.to_string())
            .header(
                "x-arweave-chunk-relative-start-offset",
                relative_start_offset.to_string(),
            )
            .header("x-arweave-chunk-read-offset", read_offset.to_string())
            .header("x-arweave-chunk-tx-data-size", data_size.to_string())
            .header("x-arweave-chunk-tx-path", tx_path)
            .header(
                "x-arweave-chunk-tx-start-offset",
                tx_start_offset.to_string(),
            );
        if let Some(tx_id) = tx_id {
            builder = builder.header("x-arweave-chunk-tx-id", tx_id);
        }
    }
    if request_headers
        .get("if-none-match")
        .is_some_and(|value| value.as_bytes() == etag.as_bytes())
    {
        return builder
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .context("failed to construct chunk not-modified response");
    }
    builder
        .status(StatusCode::OK)
        .header("content-type", content_type)
        .header("content-length", body.len().to_string())
        .header("cache-control", "public, max-age=30")
        .body(content_body(body, limits, permit).await?)
        .context("failed to construct chunk response")
}

fn is_data_id_shape(id: &str) -> bool {
    id.len() == 43
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn retrieval_error_response(id: &str, error: anyhow::Error) -> Response {
    if error.is::<crate::ContentNotFound>() {
        error_response(StatusCode::NOT_FOUND, "Not found")
    } else if error.is::<crate::UnconfirmedNotFound>() {
        // A parked discovery source might still know this ID, so never let caches keep it.
        let mut response = error_response(StatusCode::NOT_FOUND, "Not found");
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    } else {
        eprintln!("verified retrieval failed for {id}: {error:#}");
        unavailable_response("verified retrieval failed", &error)
    }
}

fn upstream_error_response(context: &str, error: anyhow::Error) -> Response {
    eprintln!("{context}: {error:#}");
    unavailable_response(context, &error)
}

fn unavailable_response(context: &str, error: &anyhow::Error) -> Response {
    let mut response = html_error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &format!(
            "{context}: {}",
            crate::diagnostics::public_error_text(error)
        ),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

// The inspector page shows these bodies verbatim, so keep them plain text.
fn plain_error_response(status: StatusCode, body: String) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap()
}

fn inspection_error_response(context: &str, error: anyhow::Error) -> Response {
    eprintln!("{context}: {error:#}");
    plain_error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        format!(
            "{context}: {}",
            crate::diagnostics::public_error_text(&error)
        ),
    )
}

fn invalid_id_response(id: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [("content-type", "text/html; charset=utf-8")],
        format!("Invalid ID: {id}"),
    )
        .into_response()
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn unmatched_response(method: &Method, uri: &Uri) -> Response {
    html_error_response(
        StatusCode::NOT_FOUND,
        &format!("Cannot {method} {}", uri.path()),
    )
}

fn html_error_response(status: StatusCode, message: &str) -> Response {
    let message = escape_html(message);
    let body = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>{message}</pre>\n</body>\n</html>\n"
    );
    Response::builder()
        .status(status)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", body.len().to_string())
        .body(Body::from(body))
        .unwrap()
}

async fn blocked_response(gateway: &Gateway, id: &str, hash: Option<&str>) -> Option<Response> {
    match measure(Stage::Policy, gateway.blocking_reason(id, hash)).await {
        Ok(None) => None,
        Ok(Some(reason)) => Some(blocked_page(id, &reason)),
        Err(error) => {
            eprintln!("blocking policy lookup failed: {error:#}");
            Some(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Content policy unavailable",
            ))
        }
    }
}

fn blocked_message(id: &str, reason: &str) -> String {
    let mut message =
        format!("Requested content blocked by this node's content policy. Blocked ID: {id}");
    if !reason.is_empty() {
        message.push_str("\nReason: ");
        message.push_str(reason);
    }
    message
}

fn blocked_page(id: &str, reason: &str) -> Response {
    let mut response = html_error_response(
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
        &blocked_message(id, reason),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn empty_error_response(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .header("content-length", "0")
        .body(Body::empty())
        .unwrap()
}

fn error_response(status: StatusCode, message: &'static str) -> Response {
    let mut builder = Response::builder();
    if status == StatusCode::NOT_FOUND {
        builder = builder.header(CACHE_CONTROL, "public, max-age=60, must-revalidate");
    }
    builder
        .status(status)
        .header(
            "content-type",
            if status == StatusCode::NOT_FOUND {
                "text/html; charset=utf-8"
            } else {
                "text/plain; charset=utf-8"
            },
        )
        .header("content-length", message.len().to_string())
        .body(Body::from(message))
        .unwrap()
}

fn request_host(headers: &HeaderMap) -> Option<String> {
    let authority = headers
        .get(HOST)?
        .to_str()
        .ok()?
        .parse::<Authority>()
        .ok()?;
    Some(authority.host().trim_end_matches('.').to_ascii_lowercase())
}

fn arns_name(headers: &HeaderMap, config: &ServerConfig) -> Option<String> {
    let host = request_host(headers)?;
    let root = config.root_host(&host)?;
    if host == root.host {
        return root.apex_name.clone();
    }
    let prefix = host.strip_suffix(&root.host)?.strip_suffix('.')?;
    let name = prefix.split('.').next()?;
    if name == "www" || (name.len() > 51 && !name.contains('_')) {
        return None;
    }
    split_arns_name(name).ok()?;
    Some(name.to_owned())
}

fn split_arns_name(name: &str) -> Result<(String, String)> {
    ensure!(
        !name.is_empty() && name.len() <= 253,
        "invalid ArNS name length"
    );
    ensure!(
        name.bytes().all(|byte| byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'-' | b'_')),
        "invalid ArNS name characters"
    );
    ensure!(
        !matches!(name.as_bytes().first(), Some(b'-' | b'_'))
            && !matches!(name.as_bytes().last(), Some(b'-' | b'_')),
        "invalid ArNS name boundary"
    );
    let mut parts = name.split('_').collect::<Vec<_>>();
    ensure!(
        parts.iter().all(|part| !part.is_empty()),
        "invalid ArNS name"
    );
    let basename = parts.pop().unwrap().to_owned();
    let undername = if parts.is_empty() {
        "@".to_owned()
    } else {
        parts.join("_")
    };
    Ok((basename, undername))
}

fn validate_host(host: &str) -> Result<()> {
    ensure!(
        !host.is_empty() && host.len() <= 253,
        "invalid ARNS_ROOT_HOST"
    );
    for label in host.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid ARNS_ROOT_HOST"
        );
        ensure!(
            label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
            "invalid ARNS_ROOT_HOST"
        );
        ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "invalid ARNS_ROOT_HOST"
        );
    }
    Ok(())
}

fn decode_pubkey(value: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = bs58::decode(value)
        .into_vec()
        .with_context(|| format!("invalid {label}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} has the wrong size"))
}

fn read_string<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    maximum: usize,
    label: &str,
) -> Result<&'a str> {
    let length = usize::try_from(read_u32(bytes, cursor, label)?)
        .with_context(|| format!("{label} length is too large"))?;
    ensure!(length <= maximum, "{label} exceeds length limit");
    std::str::from_utf8(take(bytes, cursor, length, label)?)
        .with_context(|| format!("{label} is not UTF-8"))
}

fn read_option_i64(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<Option<i64>> {
    match read_u8(bytes, cursor, label)? {
        0 => Ok(None),
        1 => Ok(Some(read_i64(bytes, cursor, label)?)),
        _ => bail!("{label} option is invalid"),
    }
}

fn read_option_u32(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<Option<u32>> {
    match read_u8(bytes, cursor, label)? {
        0 => Ok(None),
        1 => Ok(Some(read_u32(bytes, cursor, label)?)),
        _ => bail!("{label} option is invalid"),
    }
}

fn read_option_bytes32(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<()> {
    match read_u8(bytes, cursor, label)? {
        0 => Ok(()),
        1 => {
            take(bytes, cursor, 32, label)?;
            Ok(())
        }
        _ => bail!("{label} option is invalid"),
    }
}

fn read_u8(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<u8> {
    Ok(take(bytes, cursor, 1, label)?[0])
}

fn read_u16(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<u16> {
    Ok(u16::from_le_bytes(
        take(bytes, cursor, 2, label)?.try_into().unwrap(),
    ))
}

fn read_u32(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<u32> {
    Ok(u32::from_le_bytes(
        take(bytes, cursor, 4, label)?.try_into().unwrap(),
    ))
}

fn read_u64(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<u64> {
    Ok(u64::from_le_bytes(
        take(bytes, cursor, 8, label)?.try_into().unwrap(),
    ))
}

fn read_i64(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<i64> {
    Ok(i64::from_le_bytes(
        take(bytes, cursor, 8, label)?.try_into().unwrap(),
    ))
}

#[derive(Deserialize)]
struct SolanaRpcResponse<T> {
    jsonrpc: String,
    id: u64,
    result: Option<T>,
    error: Option<RpcError>,
}

impl<T> SolanaRpcResponse<T> {
    fn into_result(self) -> Result<T> {
        ensure!(
            self.jsonrpc == "2.0" && self.id == 1,
            "invalid Solana RPC envelope"
        );
        if let Some(error) = self.error {
            bail!("Solana RPC rejected request (code {})", error.code);
        }
        self.result.context("Solana RPC omitted result")
    }
}

#[derive(Deserialize)]
struct AccountInfoResult {
    #[serde(deserialize_with = "Option::deserialize")]
    value: Option<SolanaAccount>,
}

#[derive(Deserialize)]
struct RpcError {
    code: i64,
}

#[derive(Deserialize)]
struct ProgramAccount {
    pubkey: String,
    account: SolanaAccount,
}

#[derive(Deserialize)]
struct SolanaAccount {
    data: [String; 2],
    owner: String,
    executable: bool,
    space: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::{ContentWriter, SpoolBudget};
    use axum::body::HttpBody as _;

    #[test]
    fn http_profiling_requires_budget_and_explicit_content_request() {
        let budget = Semaphore::new(1);
        let request = |path| {
            Request::get(path)
                .header("x-ar-io-profile", "1")
                .body(Body::empty())
                .unwrap()
        };
        assert!(http_profile(&Request::new(Body::empty()), &budget).is_none());
        assert!(http_profile(&request("/ar-io/info"), &budget).is_none());
        let profile = http_profile(&request("/raw/private-id"), &budget).unwrap();
        assert_eq!(profile.snapshot("test")["root"], "raw");
        drop(profile);
        assert!(http_profile(&request("/"), &budget).is_none());
    }

    const ARNS_ACCOUNT: &str = "NZ4qfQeEaLwF6jmlT8XLNtBIvGDG/foSDuHpVUuCqaQ+a2p0ioe5aC2+lbeF1KeVB3WX89Ksp18jfWPgMFBF9tJsgtCTCP9M76AI6Wt+7PHPwtgIPrVmlgBd2KoBvC2lEcnNDTc0HywBgHC2ZwAAAAAAZAAAAAAAAAAAAP4JAAAAbG9sY2NoZWtjAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const ANT_ACCOUNT: &str = "4V5G8FIth1HvoAjpa37s8c/C2Ag+tWaWAF3YqgG8LaURyc0NNzQfLAEAAABAKwAAADNGX3lsZHFXX3p0NkNpXzQ3dy03Tzc2bFBwZWdwdTFyczdIMml5dWx0VlkAEA4AAAEAAAAAAC2+lbeF1KeVB3WX89Ksp18jfWPgMFBF9tJsgtCTCP9M/wEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    const ARNS_PROGRAM: &str = "2yCUx5edFvUrkibYaUa2ZXWyx9kuJkS8CwyzsgHPWdZZ";
    const ANT_PROGRAM: &str = "2MWexMHfMhGJwMHv9Qm9YAVCqjUFUJwDJAysW4oCUGk5";

    #[test]
    fn diagnostic_urls_preserve_routes_and_decode_paths() {
        let config = ServerConfig::new(
            "127.0.0.1:0",
            "ar.mrx.im",
            "http://127.0.0.1:1",
            ARNS_PROGRAM,
            ANT_PROGRAM,
            1,
        )
        .unwrap();
        let id = URL_SAFE_NO_PAD.encode([7; 32]);
        assert_eq!(
            config
                .diagnostic_target(&format!(
                    "https://foreign.invalid/{id}/a%20b%2Fc+z?x=1#part"
                ))
                .unwrap(),
            (id.clone(), Some("a b/c+z".into()))
        );
        assert_eq!(
            config
                .diagnostic_target(&format!("https://foreign.invalid/raw/{id}"))
                .unwrap(),
            (id.clone(), None)
        );
        assert_eq!(config.diagnostic_target(&id).unwrap(), (id, None));
        for host in ["gateways_haruka.ar.mrx.im", "gateways_haruka.other.example"] {
            assert_eq!(
                config
                    .diagnostic_target(&format!("https://{host}/assets/font.woff"))
                    .unwrap(),
                ("gateways_haruka".into(), Some("assets/font.woff".into()))
            );
        }
        assert!(
            config
                .diagnostic_target("https://user:secret@foreign.invalid/path")
                .is_err()
        );
        assert!(config.diagnostic_target("file:///private/path").is_err());
        assert!(
            config
                .diagnostic_target("https://foreign.invalid/%FF")
                .is_err()
        );
    }

    #[test]
    fn counter_rates_preserve_large_deltas_and_reject_resets() {
        let now = serde_json::json!(u128::MAX.to_string());
        let before = serde_json::json!((u128::MAX - 30).to_string());
        assert_eq!(
            counter_rate(&now, &before, Duration::from_secs(10)),
            Some(3.0)
        );
        assert_eq!(counter_rate(&before, &now, Duration::from_secs(10)), None);
        assert_eq!(
            counter_rate(&now, &serde_json::Value::Null, Duration::from_secs(10)),
            None
        );
        assert_eq!(counter_rate(&now, &before, Duration::ZERO), None);
    }

    #[tokio::test]
    async fn public_diagnostics_bound_concurrency_and_hide_upstream_details() {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc = format!("http://{}/private-rpc-key", listener.local_addr().unwrap());
        let app = Router::new().fallback({
            let entered = entered.clone();
            let release = release.clone();
            move || {
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    entered.notify_one();
                    release.notified().await;
                    (StatusCode::INTERNAL_SERVER_ERROR, "private upstream detail")
                }
            }
        });
        let _upstream = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let state = Arc::new(AppState {
            offsets: None,
            gateway: Gateway::new(stream_limits()).unwrap(),
            config: ServerConfig::new(
                "127.0.0.1:0",
                "example.com",
                &rpc,
                ARNS_PROGRAM,
                ANT_PROGRAM,
                2,
            )
            .unwrap(),
            admission: Admission::new(2),
            diagnostic_permits: Semaphore::new(1),
            started_at: Instant::now(),
            indexing_status: Mutex::new(serde_json::Value::Null),
        });
        let first_state = state.clone();
        let first = tokio::spawn(async move {
            serve_diagnostic(
                State(first_state),
                axum::Json(DiagnosticRequest {
                    input: "example".into(),
                }),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        let busy = serve_diagnostic(
            State(state),
            axum::Json(DiagnosticRequest {
                input: "example".into(),
            }),
        )
        .await;
        assert_eq!(busy.status(), StatusCode::TOO_MANY_REQUESTS);
        release.notify_one();
        let response = first.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(!text.contains("127.0.0.1") && !text.contains("private"));
        let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(report["status"], "unavailable");
        assert!(report["content"].is_null());
        assert!(
            report["steps"]
                .as_array()
                .unwrap()
                .iter()
                .any(|step| step["stage"] == "name_resolution" && step["status"] == "failed")
        );
    }

    #[test]
    fn formats_utc_milliseconds_across_leap_year_boundaries() {
        for (millis, expected) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_399_999, "2000-02-28T23:59:59.999Z"),
            (951_782_400_007, "2000-02-29T00:00:00.007Z"),
            (4_107_542_399_999, "2100-02-28T23:59:59.999Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
        ] {
            assert_eq!(
                iso_utc_date(UNIX_EPOCH + Duration::from_millis(millis)).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn decodes_captured_arns_and_ant_accounts() {
        let arns_bytes = STANDARD.decode(ARNS_ACCOUNT).unwrap();
        let name_hash: [u8; 32] = Sha256::digest(b"lolcchekc").into();
        let arns = decode_arns_record(&arns_bytes).unwrap();
        assert_eq!(
            bs58::encode(arns.ant).into_string(),
            "H8Pya8AGbnt39Em7Zy5EHiXGY1MEuV5MpSM2JXzNYYY3"
        );
        assert_eq!(arns.undername_limit, 100);
        assert_eq!(arns.end_timestamp, None);
        assert_eq!(arns.bump, 254);
        let (arns_address, arns_bump) = derive_pda(
            ARNS_PROGRAM,
            &[ARNS_RECORD_SEED, name_hash.as_slice()],
            "ArNS record",
        )
        .unwrap();
        assert_eq!(arns_address, "E8Vm6GR2CDdsx5FRaxQ7iVoN832mTjufN8zuB2pvzpYn");
        assert_eq!(arns_bump, arns.bump);
        let mut lease_bytes = arns_bytes.clone();
        lease_bytes[104] = 0;
        lease_bytes[113] = 1;
        lease_bytes.splice(114..114, 100_i64.to_le_bytes());
        assert_eq!(
            decode_arns_record(&lease_bytes).unwrap().end_timestamp,
            Some(100)
        );

        let mut padded_bytes = arns_bytes.clone();
        *padded_bytes.last_mut().unwrap() = 0xff;
        let padded = decode_arns_record(&padded_bytes).unwrap();
        assert_eq!(padded.name, arns.name);
        assert_eq!(padded.ant, arns.ant);
        assert_eq!(padded.undername_limit, arns.undername_limit);
        assert_eq!(padded.end_timestamp, arns.end_timestamp);
        assert_eq!(padded.bump, arns.bump);

        let ant_bytes = STANDARD.decode(ANT_ACCOUNT).unwrap();
        let ant = decode_ant_record(&ant_bytes, &arns.ant).unwrap();
        assert_eq!(ant.undername, "@");
        assert_eq!(ant.target, "3F_yldqW_zt6Ci_47w-7O76lPpegpu1rs7H2iyultVY");
        assert_eq!(ant.target_protocol, 0);
        assert_eq!(ant.ttl, 3600);
        assert_eq!(ant.bump, 255);
        let undername_hash: [u8; 32] = Sha256::digest(b"@").into();
        let (ant_address, ant_bump) = derive_pda(
            ANT_PROGRAM,
            &[
                ANT_RECORD_SEED,
                arns.ant.as_slice(),
                undername_hash.as_slice(),
            ],
            "ANT record",
        )
        .unwrap();
        assert_eq!(ant_address, "3JEvMXaLmWvya2jtEX7pgzxHqZB5iiK2GQNdFXcjj26G");
        assert_eq!(ant_bump, ant.bump);

        assert!(decode_arns_record(&arns_bytes[..100]).is_err());
        assert!(decode_ant_record(&ant_bytes[..100], &arns.ant).is_err());
        let mut wrong_hash = arns_bytes.clone();
        wrong_hash[8] ^= 1;
        assert!(decode_arns_record(&wrong_hash).is_err());
    }

    fn ant_program_account(mint: &[u8; 32], name: &str, priority: Option<u32>) -> ProgramAccount {
        let hash: [u8; 32] = Sha256::digest(name.to_ascii_lowercase()).into();
        let (pubkey, bump) =
            derive_pda(ANT_PROGRAM, &[ANT_RECORD_SEED, mint, &hash], "ANT record").unwrap();
        let mut data = ANT_RECORD_DISCRIMINATOR.to_vec();
        data.extend_from_slice(mint);
        for value in [name, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
            data.extend_from_slice(&(value.len() as u32).to_le_bytes());
            data.extend_from_slice(value.as_bytes());
        }
        data.push(0);
        data.extend_from_slice(&3600_u32.to_le_bytes());
        data.push(u8::from(priority.is_some()));
        if let Some(priority) = priority {
            data.extend_from_slice(&priority.to_le_bytes());
        }
        data.push(0);
        data.extend_from_slice(&[0; 32]);
        data.extend_from_slice(&[bump, 1, 0, 0]);
        ProgramAccount {
            pubkey,
            account: SolanaAccount {
                data: [STANDARD.encode(&data), "base64".to_owned()],
                owner: ANT_PROGRAM.to_owned(),
                executable: false,
                space: data.len(),
            },
        }
    }

    #[test]
    fn resolves_ant_after_owner_is_cleared_in_place() {
        let mint = [9; 32];
        let mut account = ant_program_account(&mint, "@", Some(0));
        let cleared = STANDARD.decode(&account.account.data[0]).unwrap();
        let owner_offset = cleared.len() - 37;
        let mut stored = cleared.clone();
        stored[owner_offset] = 1;
        stored.splice(owner_offset + 1..owner_offset + 1, [7; 32]);
        stored.resize(512, 0);
        account.account.space = stored.len();
        for clear_owner in [false, true] {
            if clear_owner {
                stored[..cleared.len()].copy_from_slice(&cleared);
            }
            account.account.data[0] = STANDARD.encode(&stored);
            let record = decode_ant_record(&stored, &mint).unwrap();
            assert_eq!(record.priority, Some(0));
            assert_eq!(record.target, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        }
        let (index, record) = select_ant_record(vec![account], ANT_PROGRAM, &mint, "@")
            .unwrap()
            .unwrap();
        assert_eq!(index, 0);
        assert_eq!(record.target, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    }

    #[test]
    fn selects_ant_records_in_deterministic_order() {
        let mint = [9; 32];
        let mut names = [
            ("z-unset", None),
            ("priority-z", Some(5)),
            ("a-unset", None),
            ("@", Some(u32::MAX)),
            ("priority-a", Some(5)),
            ("last-priority", Some(u32::MAX)),
            ("zero", Some(0)),
            ("MiXeD", Some(9)),
        ];
        for _ in 0..2 {
            for (expected_index, wanted) in [
                "@",
                "zero",
                "priority-a",
                "priority-z",
                "mixed",
                "last-priority",
                "a-unset",
                "z-unset",
            ]
            .into_iter()
            .enumerate()
            {
                let accounts = names
                    .iter()
                    .map(|(name, priority)| ant_program_account(&mint, name, *priority))
                    .collect();
                let (index, record) = select_ant_record(accounts, ANT_PROGRAM, &mint, wanted)
                    .unwrap()
                    .unwrap();
                assert_eq!(index, expected_index, "{wanted}");
                assert_eq!(record.undername, wanted);
            }
            names.reverse();
        }
        assert!(
            select_ant_record(
                vec![ant_program_account(&mint, "@", None)],
                ANT_PROGRAM,
                &mint,
                "missing"
            )
            .unwrap()
            .is_none()
        );
        assert!(
            select_ant_record(Vec::new(), ANT_PROGRAM, &mint, "missing")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_invalid_ant_record_sets() {
        let mint = [9; 32];
        let reject = |bad| {
            assert!(
                select_ant_record(
                    vec![
                        ant_program_account(&mint, "@", None),
                        ant_program_account(&mint, "valid", Some(0)),
                        bad,
                    ],
                    ANT_PROGRAM,
                    &mint,
                    "valid"
                )
                .is_err()
            );
        };
        let other = || ant_program_account(&mint, "other", None);
        let mut bad = other();
        bad.pubkey = bs58::encode([0; 32]).into_string();
        reject(bad);
        let mut bad = other();
        bad.account.owner = ARNS_PROGRAM.to_owned();
        reject(bad);
        let mut bad = other();
        bad.account.executable = true;
        reject(bad);
        let mut bad = other();
        bad.account.data[1] = "base58".to_owned();
        reject(bad);
        let mut bad = other();
        bad.account.data[0] = "!".to_owned();
        reject(bad);
        let mut bad = other();
        bad.account.space += 1;
        reject(bad);
        let mut bad = other();
        bad.account.space = MAX_SOLANA_ACCOUNT_BYTES + 1;
        reject(bad);
        reject(ant_program_account(&[8; 32], "other", None));
        reject(ant_program_account(&mint, "bad/name", None));
        reject(ant_program_account(&mint, "VaLiD", Some(99)));

        let data = STANDARD.decode(other().account.data[0].as_bytes()).unwrap();
        for offset in [0, data.len() - 4, data.len() - 1] {
            let mut bad = other();
            let mut corrupted = data.clone();
            corrupted[offset] ^= 1;
            bad.account.data[0] = STANDARD.encode(corrupted);
            reject(bad);
        }
        let mut bad = other();
        bad.account.space = 39;
        bad.account.data[0] = STANDARD.encode(&data[..39]);
        reject(bad);
        assert!(
            select_ant_record(
                vec![ant_program_account(&mint, "valid", None)],
                ANT_PROGRAM,
                &mint,
                "valid"
            )
            .is_err()
        );
        let mut oversized = vec![ant_program_account(&mint, "@", None)];
        oversized.extend(
            (0..MAX_ANT_RECORDS)
                .map(|index| ant_program_account(&mint, &format!("record{index}"), None)),
        );
        assert!(select_ant_record(oversized, ANT_PROGRAM, &mint, "record0").is_err());
    }

    #[test]
    fn rejects_incomplete_rpc_envelopes_without_leaking_messages() {
        let result = |value| -> Result<Vec<ProgramAccount>> {
            serde_json::from_value::<SolanaRpcResponse<Vec<ProgramAccount>>>(value)?.into_result()
        };
        for value in [
            serde_json::json!({"jsonrpc": "2.0", "id": 1}),
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": null}),
            serde_json::json!({"jsonrpc": "2.0", "id": 2, "result": []}),
            serde_json::json!({"jsonrpc": "1.0", "id": 1, "result": []}),
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {"value": [], "paginationKey": "more"}}),
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": [{"pubkey": "missing-account"}]}),
        ] {
            assert!(result(value).is_err());
        }
        let error = result(serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "result": [],
            "error": {"code": -32005, "message": "https://user:secret@rpc.test/?api-key=secret"}
        }))
        .err()
        .unwrap();
        assert!(!format!("{error:#}").contains("secret"));
        assert!(
            serde_json::from_value::<SolanaRpcResponse<AccountInfoResult>>(
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {}})
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn rpc_transport_errors_hide_endpoint_credentials() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url: Url = format!(
            "http://user:secret@{}/private-key?api-key=secret",
            listener.local_addr().unwrap()
        )
        .parse()
        .unwrap();
        let app = Router::new().fallback(|| async { StatusCode::INTERNAL_SERVER_ERROR });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let gateway = Gateway::new(stream_limits()).unwrap();
        let errors = [
            account_info(&gateway, &url, ARNS_PROGRAM, ARNS_PROGRAM)
                .await
                .unwrap_err(),
            ant_undername(&gateway, &url, ANT_PROGRAM, &[0; 32], "@")
                .await
                .err()
                .unwrap(),
        ];
        for error in errors {
            let response = upstream_error_response("ArNS resolution failed", error);
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let body = std::str::from_utf8(&body).unwrap();
            assert!(body.contains("Solana RPC request failed"));
            assert!(!body.contains("secret"));
            assert!(!body.contains("private-key"));
        }
        server.abort();
    }

    #[tokio::test]
    async fn preserves_arns_resolution_when_content_is_unavailable() {
        let unavailable = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rpc_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/",
                axum::routing::post({
                    let rpc_calls = rpc_calls.clone();
                    move |body: axum::body::Bytes| {
                        let rpc_calls = rpc_calls.clone();
                        async move {
                            rpc_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let account = match request["params"][0].as_str().unwrap() {
                                "E8Vm6GR2CDdsx5FRaxQ7iVoN832mTjufN8zuB2pvzpYn" => {
                                    Some((ARNS_ACCOUNT, ARNS_PROGRAM))
                                }
                                "3JEvMXaLmWvya2jtEX7pgzxHqZB5iiK2GQNdFXcjj26G" => {
                                    Some((ANT_ACCOUNT, ANT_PROGRAM))
                                }
                                _ => None,
                            };
                            let value = account.map(|(data, owner)| {
                                serde_json::json!({
                                    "data": [data, "base64"],
                                    "owner": owner,
                                    "executable": false,
                                    "space": STANDARD.decode(data).unwrap().len(),
                                })
                            });
                            json_response(&serde_json::json!({
                                "jsonrpc": "2.0", "id": 1, "result": {"value": value},
                            }))
                        }
                    }
                }),
            )
            .route(
                "/graphql",
                axum::routing::post(|| async {
                    json_response(&serde_json::json!({"data": {"transactions": {"edges": []}}}))
                }),
            )
            .fallback({
                let unavailable = unavailable.clone();
                move || {
                    let unavailable = unavailable.clone();
                    async move {
                        if unavailable.load(std::sync::atomic::Ordering::Relaxed) {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            StatusCode::NOT_FOUND
                        }
                    }
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let _upstream = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let state = Arc::new(AppState {
            offsets: None,
            gateway: Gateway::new(
                Config::new(
                    &upstream,
                    &upstream,
                    vec![upstream.clone()],
                    Duration::from_secs(2),
                    1,
                    4096,
                )
                .unwrap(),
            )
            .unwrap(),
            config: ServerConfig::new(
                "127.0.0.1:0",
                "example.com,other.example",
                &upstream,
                ARNS_PROGRAM,
                ANT_PROGRAM,
                2,
            )
            .unwrap(),
            admission: Admission::new(2),
            diagnostic_permits: Semaphore::new(1),
            started_at: Instant::now(),
            indexing_status: Mutex::new(serde_json::Value::Null),
        });
        let app = Router::new()
            .route("/", get(serve_arns))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        // Confirmed misses are cached, so the upstream failure must run first.
        for (method, missing_upstream, status, cache_control) in [
            (
                Method::GET,
                true,
                StatusCode::SERVICE_UNAVAILABLE,
                "no-store",
            ),
            (
                Method::HEAD,
                false,
                StatusCode::NOT_FOUND,
                "public, max-age=60, must-revalidate",
            ),
            (
                Method::GET,
                false,
                StatusCode::NOT_FOUND,
                "public, max-age=60, must-revalidate",
            ),
        ] {
            unavailable.store(missing_upstream, std::sync::atomic::Ordering::Relaxed);
            let host = if method == Method::HEAD {
                "lolcchekc.example.com"
            } else {
                "lolcchekc.other.example"
            };
            let response = client
                .request(method, &base)
                .header(HOST, host)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(
                response.headers()["x-arns-resolved-id"],
                "3F_yldqW_zt6Ci_47w-7O76lPpegpu1rs7H2iyultVY"
            );
            assert_eq!(response.headers()["x-arns-ttl-seconds"], "3600");
            assert_eq!(
                response.headers()["x-arns-ant-id"],
                "H8Pya8AGbnt39Em7Zy5EHiXGY1MEuV5MpSM2JXzNYYY3"
            );
            assert_eq!(response.headers()[CACHE_CONTROL], cache_control);
            assert!(!response.headers().contains_key("x-ar-io-verified"));
            assert_eq!(rpc_calls.load(std::sync::atomic::Ordering::Relaxed), 2);
        }
        let response = client
            .get(&base)
            .header(HOST, "missing.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(!response.headers().contains_key("x-arns-resolved-id"));
        assert!(!response.headers().contains_key("x-arns-ttl-seconds"));

        let mut manifest = response_fixture(
            br#"{"manifest":"arweave/paths","version":"0.1.0","index":{"path":"missing.html"},"paths":{}}"#,
        );
        manifest.id = "3F_yldqW_zt6Ci_47w-7O76lPpegpu1rs7H2iyultVY".to_owned();
        manifest.content_type = MANIFEST_CONTENT_TYPE.to_owned();
        state
            .gateway
            .cache
            .lock()
            .unwrap()
            .insert(manifest, 1, 4096);
        let response = client
            .get(&base)
            .header(HOST, "lolcchekc.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers()["x-arns-resolved-id"],
            "3F_yldqW_zt6Ci_47w-7O76lPpegpu1rs7H2iyultVY"
        );
        assert_eq!(response.headers()["x-arns-ttl-seconds"], "3600");
        assert_eq!(
            response.headers()[CACHE_CONTROL],
            "public, max-age=60, must-revalidate"
        );
    }

    #[tokio::test]
    async fn arns_cache_coalesces_refreshes_and_never_serves_expired_failures() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let unavailable = Arc::new(AtomicBool::new(false));
        let mut ant = STANDARD.decode(ANT_ACCOUNT).unwrap();
        ant[93..97].copy_from_slice(&10_u32.to_le_bytes());
        let ant = Arc::new(Mutex::new(ant));
        let app = Router::new().route(
            "/",
            post({
                let calls = calls.clone();
                let unavailable = unavailable.clone();
                let ant = ant.clone();
                move |body: axum::body::Bytes| {
                    let calls = calls.clone();
                    let unavailable = unavailable.clone();
                    let ant = ant.clone();
                    async move {
                        calls.fetch_add(1, Ordering::Relaxed);
                        if unavailable.load(Ordering::Relaxed) {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let account = match request["params"][0].as_str().unwrap() {
                            "E8Vm6GR2CDdsx5FRaxQ7iVoN832mTjufN8zuB2pvzpYn" => {
                                Some((ARNS_ACCOUNT.to_owned(), ARNS_PROGRAM))
                            }
                            "3JEvMXaLmWvya2jtEX7pgzxHqZB5iiK2GQNdFXcjj26G" => {
                                Some((STANDARD.encode(&*ant.lock()), ANT_PROGRAM))
                            }
                            _ => None,
                        };
                        let value = account.map(|(data, owner)| {
                            serde_json::json!({
                                "space": STANDARD.decode(&data).unwrap().len(),
                                "data": [data, "base64"], "owner": owner, "executable": false,
                            })
                        });
                        json_response(&serde_json::json!({
                            "jsonrpc": "2.0", "id": 1, "result": {"value": value},
                        }))
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let gateway = Gateway::new(
            Config::new(
                &upstream,
                &upstream,
                vec![upstream.clone()],
                Duration::from_secs(2),
                1,
                4096,
            )
            .unwrap(),
        )
        .unwrap();
        let config = ServerConfig::new(
            "127.0.0.1:0",
            "example.com",
            &upstream,
            ARNS_PROGRAM,
            ANT_PROGRAM,
            8,
        )
        .unwrap();
        assert!(
            config
                .arns
                .resolve(&gateway, "Lolcchekc".into())
                .await
                .is_err()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        let (first, second) = tokio::join!(
            resolve_arns(&gateway, &config, "lolcchekc".into()),
            config.arns.resolve(&gateway, "lolcchekc".into()),
        );
        let first = first.unwrap().unwrap();
        assert!(Arc::ptr_eq(&first, &second.unwrap().unwrap()));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        let target = URL_SAFE_NO_PAD.encode([9; 32]);
        ant.lock()[49..92].copy_from_slice(target.as_bytes());
        let hit = config
            .arns
            .resolve(&gateway, "lolcchekc".into())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hit.ttl, 10);
        assert_eq!(hit.resolved_id, first.resolved_id);
        assert_eq!(hit.resolved_at, first.resolved_at);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::time::resume();
        unavailable.store(true, Ordering::Relaxed);
        for _ in 0..2 {
            assert!(
                resolve_arns(&gateway, &config, "lolcchekc".into())
                    .await
                    .is_err()
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 4);
        unavailable.store(false, Ordering::Relaxed);
        let refreshed = resolve_arns(&gateway, &config, "lolcchekc".into())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(refreshed.resolved_id, target);
        assert_eq!(calls.load(Ordering::Relaxed), 6);

        ant.lock()[93..97].copy_from_slice(&0_u32.to_le_bytes());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::time::resume();
        for _ in 0..3 {
            let resolution = resolve_arns(&gateway, &config, "lolcchekc".into())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resolution.ttl, 0);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 12);
        for _ in 0..2 {
            assert!(
                resolve_arns(&gateway, &config, "missing".into())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 14);
    }

    #[tokio::test(start_paused = true)]
    async fn arns_cache_expires_at_the_deadline_and_evicts_the_least_used_name() {
        let mut cache = ArnsCache::default();
        let resolution = |name: String| {
            Arc::new(Resolution {
                name,
                basename: String::new(),
                record: "@".into(),
                resolved_id: URL_SAFE_NO_PAD.encode([1; 32]),
                ttl: 10,
                ant_id: String::new(),
                limit: 0,
                index: 0,
                resolved_at: 0,
                expires_at: StreamInstant::now() + Duration::from_secs(10),
            })
        };
        for index in 0..MAX_CACHED_ARNS_RESOLUTIONS {
            cache.insert(resolution(index.to_string()));
        }
        assert!(cache.get("0").is_some());
        cache.insert(resolution("new".into()));
        assert_eq!(cache.entries.len(), MAX_CACHED_ARNS_RESOLUTIONS);
        assert!(cache.get("1").is_none());
        assert!(cache.get("0").is_some());
        tokio::time::advance(Duration::from_millis(9999)).await;
        assert!(cache.get("0").is_some());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(cache.get("0").is_none());
    }

    #[tokio::test]
    async fn enforces_undername_limit_at_serving_boundary() {
        let mut arns_bytes = STANDARD.decode(ARNS_ACCOUNT).unwrap();
        arns_bytes[114..116].copy_from_slice(&1_u16.to_le_bytes());
        let mint = decode_arns_record(&arns_bytes).unwrap().ant;
        let account_json = |account: SolanaAccount| {
            serde_json::json!({
                "data": account.data,
                "owner": account.owner,
                "executable": account.executable,
                "space": account.space,
            })
        };
        let root = ant_program_account(&mint, "@", None);
        let root_address = root.pubkey;
        let root = account_json(root.account);
        let records: Vec<_> = [("extra", None), ("@", None), ("paid", Some(7))]
            .into_iter()
            .map(|(name, priority)| {
                let account = ant_program_account(&mint, name, priority);
                serde_json::json!({
                    "pubkey": account.pubkey,
                    "account": account_json(account.account),
                })
            })
            .collect();
        let arns = serde_json::json!({
            "data": [STANDARD.encode(&arns_bytes), "base64"],
            "owner": ARNS_PROGRAM, "executable": false, "space": arns_bytes.len(),
        });
        let app = Router::new().route(
            "/",
            axum::routing::post(move |body: axum::body::Bytes| {
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let result = match request["method"].as_str() {
                    Some("getAccountInfo") => serde_json::json!({"value":
                        if request["params"][0] == "E8Vm6GR2CDdsx5FRaxQ7iVoN832mTjufN8zuB2pvzpYn" {
                            arns.clone()
                        } else if request["params"][0] == root_address {
                            root.clone()
                        } else {
                            serde_json::Value::Null
                        }
                    }),
                    Some("getProgramAccounts") => serde_json::json!(records),
                    _ => serde_json::Value::Null,
                };
                async move {
                    serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let gateway = Gateway::new(stream_limits()).unwrap();
        let bytes = b"paid content".to_vec();
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        gateway.cache.lock().unwrap().insert(
            VerifiedData {
                content_length: bytes.len(),
                bytes: bytes.into(),
                cache_hit: false,
                id: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                block_height: 1,
                block_hash: None,
                stable_anchor: true,
                content_type: "text/plain".to_owned(),
                content_encoding: None,
                etag: format!("\"{}\"", URL_SAFE_NO_PAD.encode(digest)),
                sha256: super::super::hex(&digest),
                indexing_root: None,
            },
            1,
            1024,
        );
        let state = AppState {
            offsets: None,
            gateway,
            config: ServerConfig::new(
                "127.0.0.1:0",
                "example.com",
                &rpc_url,
                ARNS_PROGRAM,
                ANT_PROGRAM,
                8,
            )
            .unwrap(),
            admission: Admission::new(8),
            diagnostic_permits: Semaphore::new(1),
            started_at: Instant::now(),
            indexing_status: Mutex::new(serde_json::Value::Null),
        };
        for (name, status, index) in [
            ("lolcchekc", StatusCode::OK, Some("0")),
            ("paid_lolcchekc", StatusCode::OK, Some("1")),
            ("extra_lolcchekc", StatusCode::PAYMENT_REQUIRED, None),
            ("missing_lolcchekc", StatusCode::NOT_FOUND, None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(HOST, format!("{name}.example.com").parse().unwrap());
            let response = serve_arns_path(
                &state,
                &Method::GET,
                &headers,
                "",
                state.admission.acquire(RequestClass::Content).unwrap(),
            )
            .await;
            assert_eq!(response.status(), status, "{name}");
            if let Some(index) = index {
                assert_eq!(response.headers()["x-arns-record-index"], index);
                assert_eq!(response.headers()["x-arns-undername-limit"], "1");
                assert_eq!(
                    axum::body::to_bytes(response.into_body(), 1024)
                        .await
                        .unwrap()
                        .as_ref(),
                    b"paid content"
                );
            }
        }
        server.abort();
    }

    #[test]
    fn checks_lease_expiry_and_config_pda() {
        assert_eq!(
            arns_lease_remaining(100, 10, Duration::from_millis(109_500)).unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(
            arns_lease_remaining(100, 10, Duration::from_secs(110)).unwrap(),
            Duration::ZERO
        );
        let mut config = vec![0; 182];
        config[..8].copy_from_slice(&ARNS_CONFIG_DISCRIMINATOR);
        config[104..112].copy_from_slice(&10_i64.to_le_bytes());
        config[178] = 255;
        config[179..].copy_from_slice(&[1, 0, 0]);
        assert_eq!(decode_arns_config(&config).unwrap(), (10, 255));
        let (config_address, config_bump) =
            derive_pda(ARNS_PROGRAM, &[ARNS_CONFIG_SEED], "ArNS config").unwrap();
        assert_eq!(
            config_address,
            "ENuQZZYp778k5cCAovtD4gS2JxHQ3jVd3fKmNmtcZqQ2"
        );
        assert_eq!(config_bump, 255);
        assert!(arns_lease_remaining(i64::MAX, 1, Duration::ZERO).is_err());
    }

    #[test]
    fn rejects_saturated_requests_and_releases_permits() {
        let permits = Admission::new(1);
        let held = permits.acquire(RequestClass::Content).unwrap();
        let response = permits.acquire(RequestClass::Content).unwrap_err();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(held);
        assert!(permits.acquire(RequestClass::Content).is_ok());
        assert!(
            ServerConfig::new(
                "127.0.0.1:0",
                "ar.mrx.im",
                "http://127.0.0.1:1",
                ARNS_PROGRAM,
                ANT_PROGRAM,
                0,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn cancelled_chunk_request_keeps_capacity_until_verified_cache_admission() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let payload = b"continued cold chunk";
        let mut end = [0; 32];
        end[16..].copy_from_slice(&(payload.len() as u128).to_be_bytes());
        let hash = crate::sha256(&[payload]);
        let data_root = crate::hash_leaf(&hash, &end);
        let tx_root = crate::hash_leaf(&data_root, &end);
        let reply = serde_json::json!({
            "chunk": URL_SAFE_NO_PAD.encode(payload),
            "data_path": URL_SAFE_NO_PAD.encode([hash.as_slice(), &end].concat()),
            "tx_path": URL_SAFE_NO_PAD.encode([data_root.as_slice(), &end].concat()),
        });
        let index_entry = |weave: u128, root: [u8; 32]| {
            let mut bytes = vec![0; 48];
            bytes.extend_from_slice(&16_u16.to_be_bytes());
            bytes.extend_from_slice(&weave.to_be_bytes());
            bytes.push(32);
            bytes.extend_from_slice(&root);
            bytes
        };
        let previous = index_entry(1000, [0; 32]);
        let current = index_entry(1000 + payload.len() as u128, tx_root);
        let replies = Arc::new(std::collections::BTreeMap::from([
            ("/info", br#"{"height":51}"#.to_vec()),
            ("/block_index2/0/0", previous.clone()),
            ("/block_index2/1/1", current.clone()),
            ("/block_index2/0/1", [previous, current].concat()),
        ]));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let fetches = Arc::new(AtomicUsize::new(0));
        let upstream = Router::new().fallback({
            let started = started.clone();
            let release = release.clone();
            let fetches = fetches.clone();
            move |request: axum::extract::Request| {
                let replies = replies.clone();
                let reply = reply.clone();
                let started = started.clone();
                let release = release.clone();
                let fetches = fetches.clone();
                async move {
                    if request.uri().path() == "/chunk/1001" {
                        fetches.fetch_add(1, Ordering::Relaxed);
                        started.notify_one();
                        release.notified().await;
                        return (StatusCode::OK, serde_json::to_vec(&reply).unwrap());
                    }
                    match replies.get(request.uri().path()) {
                        Some(body) => (StatusCode::OK, body.clone()),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_url = format!("http://{}", listener.local_addr().unwrap());
        let _upstream = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        }));
        let state = Arc::new(AppState {
            offsets: None,
            gateway: Gateway::new(
                Config::new(
                    &upstream_url,
                    &upstream_url,
                    vec![upstream_url.clone()],
                    Duration::from_secs(5),
                    1,
                    1024,
                )
                .unwrap(),
            )
            .unwrap(),
            config: ServerConfig::new(
                "127.0.0.1:0",
                "example.com",
                &upstream_url,
                ARNS_PROGRAM,
                ANT_PROGRAM,
                18,
            )
            .unwrap(),
            admission: Admission::new(18),
            diagnostic_permits: Semaphore::new(1),
            started_at: Instant::now(),
            indexing_status: Mutex::new(serde_json::Value::Null),
        });
        let caller = tokio::spawn({
            let state = state.clone();
            async move {
                serve_chunk_response(
                    &state,
                    "1001",
                    &HeaderMap::new(),
                    false,
                    &Method::GET,
                    &Uri::from_static("/chunk/1001"),
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), started.notified())
            .await
            .unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        let headers = HeaderMap::new();
        let uri = Uri::from_static("/chunk-data/01001");
        let method = Method::GET;
        let duplicate = || {
            Box::pin(serve_chunk_response(
                &state, "01001", &headers, true, &method, &uri,
            ))
        };
        for _ in 0..8 {
            let mut wave: Vec<_> = (0..8).map(|_| duplicate()).collect();
            for request in &mut wave {
                assert!(futures_util::poll!(request.as_mut()).is_pending());
            }
            assert_eq!(state.admission.chunks.available_permits(), 0);
            drop(wave);
            assert_eq!(state.admission.chunks.available_permits(), 8);
        }
        let snapshot = state.admission.snapshot(Duration::ZERO).unwrap();
        let chunk = &snapshot["stats"]["chunk"];
        assert_eq!(chunk["retained_started"], 1);
        assert_eq!(chunk["retained"]["current"], 1);
        assert_eq!(chunk["retrieval_callers"], 65);
        assert_eq!(chunk["retrieval_joins"], 64);
        assert_eq!(chunk["unique_retrievals"]["current"], 1);
        assert_eq!(chunk["followers"]["peak"], 8);
        assert_eq!(chunk["followers"]["current"], 0);
        let other_slots = state.admission.chunks.try_acquire_many(8).unwrap();

        let app = Router::new()
            .route("/chunk/{offset}", get(serve_chunk))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/chunk/1001", listener.local_addr().unwrap());
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let saturated = tokio::time::timeout(Duration::from_secs(1), client.get(&url).send())
            .await
            .expect("cancelled retrieval released its capacity")
            .unwrap();
        assert_eq!(saturated.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(saturated.headers()["retry-after"], "5");
        assert_eq!(saturated.headers()[CACHE_CONTROL], "no-store");
        release.notify_one();
        let available =
            tokio::time::timeout(Duration::from_secs(5), state.admission.chunks.acquire())
                .await
                .unwrap()
                .unwrap();
        drop(available);
        let snapshot = state.admission.snapshot(Duration::ZERO).unwrap();
        assert_eq!(snapshot["stats"]["rejected_chunk_cap"], 1);
        let chunk = &snapshot["stats"]["chunk"];
        assert_eq!(chunk["retained"]["current"], 0);
        assert_eq!(chunk["detached_succeeded"], 1);
        assert_eq!(chunk["unique_retrievals"]["current"], 0);
        drop(other_slots);
        assert_eq!(chunk["retained"]["peak"], 1);
        assert_eq!(chunk["retained_released"], 1);
        assert!(chunk["released_retention_us"].as_u64().unwrap() > 0);
        let cached = client.get(&url).send().await.unwrap();
        assert_eq!(cached.status(), StatusCode::OK);
        assert_eq!(cached.headers()["x-cache"], "HIT");
        let body: serde_json::Value = cached.json().await.unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(body["chunk"].as_str().unwrap())
                .unwrap(),
            payload
        );
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cancelled_data_request_finishes_retrieval_and_caches() {
        use std::sync::atomic::Ordering;

        let (fixture, id, _, _fixture_server, chunk_requests) =
            crate::tests::retrieval_fixture(b"continued cold data", &[], None).await;
        let upstream = fixture.config.trusted_node_url.clone();
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let proxy = Router::new().fallback({
            let started = started.clone();
            let release = release.clone();
            move |uri: Uri| {
                let started = started.clone();
                let release = release.clone();
                let target = format!("{}{uri}", upstream.trim_end_matches('/'));
                async move {
                    if uri.path().starts_with("/chunk/") {
                        started.notify_one();
                        release.notified().await;
                    }
                    let client = reqwest::Client::builder().no_proxy().build().unwrap();
                    let response = client.get(target).send().await.unwrap();
                    let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
                    (status, response.bytes().await.unwrap().to_vec())
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", listener.local_addr().unwrap());
        let _proxy = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, proxy).await.unwrap();
        }));
        let state = Arc::new(AppState {
            offsets: None,
            gateway: Gateway::new(
                Config::new(
                    &proxy_url,
                    &proxy_url,
                    vec![proxy_url.clone()],
                    Duration::from_secs(5),
                    1,
                    16 * 1024,
                )
                .unwrap(),
            )
            .unwrap(),
            config: ServerConfig::new(
                "127.0.0.1:0",
                "example.com",
                &proxy_url,
                ARNS_PROGRAM,
                ANT_PROGRAM,
                2,
            )
            .unwrap(),
            admission: Admission::new(2),
            diagnostic_permits: Semaphore::new(1),
            started_at: Instant::now(),
            indexing_status: Mutex::new(serde_json::Value::Null),
        });
        let decoded = decode_fixed::<32>(&id, "data ID").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_str(&format!("{}.example.com", sandbox_name(&decoded))).unwrap(),
        );
        let request = |state: Arc<AppState>| {
            let id = id.clone();
            let headers = headers.clone();
            async move {
                let uri = Uri::try_from(format!("/raw/{id}")).unwrap();
                serve_raw(State(state), Path(id), Method::GET, uri, headers).await
            }
        };

        let caller = tokio::spawn(request(state.clone()));
        tokio::time::timeout(Duration::from_secs(5), started.notified())
            .await
            .unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        for _ in 0..16 {
            let mut duplicate = Box::pin(request(state.clone()));
            assert!(futures_util::poll!(duplicate.as_mut()).is_pending());
            drop(duplicate);
            assert_eq!(state.admission.shared.available_permits(), 1);
        }
        let mut live = Box::pin(request(state.clone()));
        assert!(futures_util::poll!(live.as_mut()).is_pending());
        let snapshot = state.admission.snapshot(Duration::ZERO).unwrap();
        assert_eq!(snapshot["stats"]["content"]["retained"]["current"], 1);
        assert_eq!(snapshot["stats"]["content"]["retrieval_joins"], 17);
        assert_eq!(snapshot["stats"]["content"]["followers"]["current"], 1);
        release.notify_one();
        let response = live.await;
        assert_eq!(response.status(), StatusCode::OK);
        let spare = tokio::time::timeout(Duration::from_secs(5), state.admission.shared.acquire())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.admission.shared.available_permits(), 0);
        drop(response);
        drop(spare);
        let idle = tokio::time::timeout(
            Duration::from_secs(5),
            state.admission.shared.acquire_many(2),
        )
        .await
        .expect("detached retrieval finished")
        .unwrap();
        drop(idle);
        let snapshot = state.admission.snapshot(Duration::ZERO).unwrap();
        let content = &snapshot["stats"]["content"];
        assert_eq!(content["current"], 0);
        assert_eq!(content["retained"]["current"], 0);
        assert_eq!(content["retained_released"], 1);

        let profile = Profile::http("raw");
        let cached = profiling::scope(Some(profile.clone()), request(state.clone())).await;
        assert_eq!(cached.status(), StatusCode::OK);
        assert_eq!(cached.headers()["x-cache"], "HIT");
        assert_eq!(chunk_requests.load(Ordering::Relaxed), 1);
        let body = axum::body::to_bytes(cached.into_body(), 16 * 1024)
            .await
            .unwrap();
        assert!(!body.is_empty());
        let snapshot = profile.snapshot("test");
        assert_eq!(snapshot["outcome"], "complete");
        assert_eq!(snapshot["stages"]["retrieval"]["completed"], 1);
        assert_eq!(snapshot["stages"]["response_build"]["completed"], 1);
    }

    fn stream_limits() -> Config {
        Config::new(
            "http://127.0.0.1:1",
            "http://127.0.0.1:1",
            vec!["http://127.0.0.1:1".to_owned()],
            Duration::from_secs(1),
            1,
            RESPONSE_CHUNK_BYTES * 4,
        )
        .unwrap()
    }

    // gzip-compressed "hello", including its CRC32 and uncompressed length.
    const GZIP_HELLO: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 3, 203, 72, 205, 201, 201, 7, 0, 134, 166, 16, 54, 5, 0, 0, 0,
    ];

    fn response_fixture(bytes: &[u8]) -> VerifiedData {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        VerifiedData {
            bytes: bytes.to_vec().into(),
            cache_hit: false,
            id: "fqheRv90pWZYwxcsNyVafsoT9tOipnSa_8tVMMX9b3s".to_owned(),
            block_height: 1_993_814,
            block_hash: None,
            stable_anchor: true,
            content_type: "text/plain; charset=utf-8".to_owned(),
            content_encoding: None,
            content_length: bytes.len(),
            etag: format!("\"{}\"", URL_SAFE_NO_PAD.encode(digest)),
            sha256: super::super::hex(&digest),
            indexing_root: None,
        }
    }

    #[tokio::test]
    async fn verified_arns_root_requires_verified_content_and_manifest_targets() {
        let gateway = Gateway::new(stream_limits()).unwrap();
        let direct = response_fixture(b"home");
        let id = direct.id.clone();
        gateway.cache.lock().unwrap().insert(direct, 8, 4096);
        let home = verified_arns_root(&gateway, &id).await.unwrap();
        assert_eq!(home.bytes.read_all(4).await.unwrap().as_ref(), b"home");

        let missing = URL_SAFE_NO_PAD.encode([9; 32]);
        gateway.not_found.lock().unwrap().insert(
            missing.clone(),
            (Instant::now() + Duration::from_secs(60), true),
        );
        let manifest = |key: u8, field: &str, target: &str| {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "manifest": "arweave/paths", "version": "0.2.0",
                (field): {"id": target}, "paths": {}
            }))
            .unwrap();
            let mut data = response_fixture(&bytes);
            let root = URL_SAFE_NO_PAD.encode([key; 32]);
            data.id = root.clone();
            data.content_type = MANIFEST_CONTENT_TYPE.to_owned();
            gateway.cache.lock().unwrap().insert(data, 8, 4096);
            root
        };
        for root in [manifest(1, "index", &id), manifest(2, "fallback", &id)] {
            let target = verified_arns_root(&gateway, &root).await.unwrap();
            assert_eq!(target.id, id);
            assert_eq!(target.etag, home.etag);
        }
        let invalid = manifest(3, "index", "bad");
        assert!(verified_arns_root(&gateway, &invalid).await.is_err());
        let unavailable = manifest(4, "index", &missing);
        for root in [missing, unavailable] {
            let result = verified_arns_root(&gateway, &root).await;
            assert!(result.is_err_and(|error| error.is::<crate::ContentNotFound>()));
        }
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; inserts and removes blocking fixtures"]
    async fn apex_manifest_and_blocking_policy_cover_cached_targets() {
        let database_url = std::env::var("DATABASE_URL").unwrap();
        let (policy, connection) = tokio_postgres::connect(&database_url, tokio_postgres::NoTls)
            .await
            .unwrap();
        let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        let database: String = policy
            .query_one("SELECT current_database()", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(database, "ar_io_rust_test");
        let mut store = crate::database::BlockStore::connect(&database_url)
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let id = |byte: u8| URL_SAFE_NO_PAD.encode([byte; 32]);
        let manifest_id = id(1);
        let good_id = id(2);
        let blocked_id = id(3);
        let hashed_id = id(4);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "manifest": "arweave/paths", "version": "0.2.0",
            "index": {"id": good_id},
            "paths": {"hello.txt": {"id": good_id}, "blocked": {"id": blocked_id}},
            "fallback": {"id": hashed_id}
        }))
        .unwrap();
        let mut gateway = Gateway::new(stream_limits()).unwrap();
        gateway.policy_store = Some(Arc::new(store.reconnect().await.unwrap()));
        gateway.block_store = Some(Arc::new(store));
        for (id, bytes, content_type) in [
            (&manifest_id, manifest.as_slice(), MANIFEST_CONTENT_TYPE),
            (&good_id, b"hello".as_slice(), "text/plain"),
            (&hashed_id, b"blocked fallback".as_slice(), "text/plain"),
        ] {
            let mut verified = response_fixture(bytes);
            verified.id = id.clone();
            verified.content_type = content_type.to_owned();
            gateway.cache.lock().unwrap().insert(
                verified,
                gateway.config.cache_max_entries,
                gateway.config.cache_max_bytes,
            );
        }
        let config = ServerConfig::new(
            "127.0.0.1:0",
            "example.com, deep.example.com",
            "http://127.0.0.1:1",
            ARNS_PROGRAM,
            ANT_PROGRAM,
            2,
        )
        .unwrap()
        .with_routing(Some(&manifest_id), None, 3600)
        .unwrap();
        let serving_store = Arc::clone(gateway.block_store.as_ref().unwrap());
        let state = Arc::new(AppState {
            offsets: None,
            gateway,
            config,
            admission: Admission::new(2),
            diagnostic_permits: Semaphore::new(1),
            started_at: Instant::now(),
            indexing_status: Mutex::new(serde_json::Value::Null),
        });
        let _occupied_chunk = state.admission.acquire(RequestClass::Chunk).unwrap();
        let app = Router::new()
            .route("/", get(serve_arns))
            .route("/raw/{id}", get(serve_raw))
            .route("/chunk/{offset}", get(serve_chunk))
            .route("/{*path}", get(serve_path))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        assert_eq!(
            client
                .get(format!("{base}/chunk/1"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE,
        );
        for path in ["/", "/hello.txt"] {
            let response = client
                .get(format!("{base}{path}"))
                .header(HOST, "deep.example.com")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[CACHE_CONTROL],
                "public, max-age=3600, must-revalidate"
            );
            assert_eq!(response.bytes().await.unwrap().as_ref(), b"hello");
        }
        let malformed = client
            .get(format!("{base}/hello.txt"))
            .header(HOST, "deep.example.com")
            .header("range", "broken")
            .send()
            .await
            .unwrap();
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            malformed.headers()[CACHE_CONTROL],
            "public, max-age=3600, must-revalidate"
        );
        assert_eq!(malformed.text().await.unwrap(), "Malformed 'range' header");
        let blocked_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(b"blocked fallback"));
        policy
            .execute(
                "INSERT INTO public.content_blocklist(kind,value) VALUES
             ('id',$1),('hash',$2),('name','blocked-name')",
                &[&blocked_id, &blocked_hash],
            )
            .await
            .unwrap();
        let sandbox_host = |byte: u8| format!("{}.example.com", sandbox_name(&[byte; 32]));
        for (host, path) in [
            ("deep.example.com".to_owned(), "/blocked".to_owned()),
            ("deep.example.com".to_owned(), "/missing".to_owned()),
            (sandbox_host(3), format!("/raw/{blocked_id}")),
            ("example.com".to_owned(), format!("/{blocked_id}")),
            ("example.com".to_owned(), format!("/{blocked_id}/path")),
            ("127.0.0.1".to_owned(), format!("/raw/{blocked_id}")),
            (sandbox_host(4), format!("/raw/{hashed_id}")),
            ("blocked-name.deep.example.com".to_owned(), "/".to_owned()),
            (sandbox_host(3), "/".to_owned()),
        ] {
            let response = client
                .get(format!("{base}{path}"))
                .header(HOST, host)
                .header(
                    "if-none-match",
                    format!(
                        "\"{}\"",
                        URL_SAFE_NO_PAD.encode(Sha256::digest(b"blocked fallback"))
                    ),
                )
                .header("range", "bytes=0-1")
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
                "{path}"
            );
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            assert!(response.text().await.unwrap().contains("Blocked ID: "));
        }
        let response = client
            .get(format!("{base}/"))
            .header(HOST, sandbox_host(2))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers()[CACHE_CONTROL],
            "public, max-age=60, must-revalidate"
        );
        let response = client
            .get(format!("{base}/{good_id}"))
            .header(HOST, "deep.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response.headers()["location"],
            format!(
                "https://{}.deep.example.com/{good_id}?",
                sandbox_name(&[2; 32])
            )
        );
        let response = client
            .get(format!("{base}/raw/{good_id}"))
            .header(HOST, "example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response.headers()["location"],
            format!("https://{}/raw/{good_id}?", sandbox_host(2))
        );
        let raw_url = format!("{base}/raw/{good_id}");
        let raw_host = sandbox_host(2);
        let reason = "Reported phishing <script>alert('x')</script> & fraud";
        policy
            .execute(
                "INSERT INTO public.content_blocklist(kind,value,reason) VALUES('id',$1,$2)",
                &[&good_id, &reason],
            )
            .await
            .unwrap();
        let response = client
            .get(&raw_url)
            .header(HOST, &raw_host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        let body = response.text().await.unwrap();
        assert!(body.contains(&escape_html(reason)));
        assert!(!body.contains("<script>"));
        policy
            .execute(
                "UPDATE public.content_blocklist SET reason=NULL WHERE kind='id' AND value=$1",
                &[&good_id],
            )
            .await
            .unwrap();
        let response = client
            .get(&raw_url)
            .header(HOST, &raw_host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert!(!response.text().await.unwrap().contains("Reason:"));
        policy
            .execute(
                "DELETE FROM public.content_blocklist WHERE kind='id' AND value=$1",
                &[&good_id],
            )
            .await
            .unwrap();
        let response = client
            .get(&raw_url)
            .header(HOST, &raw_host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "hello");

        policy
            .batch_execute("BEGIN; LOCK TABLE public.block_index_state IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        let queued = tokio::spawn(async move { serving_store.state().await.unwrap() });
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let blocked: bool = policy
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                         WHERE datname=current_database() AND wait_event_type='Lock'
                           AND query LIKE 'SELECT start_height, imported_through, checkpoint_height,%')",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if blocked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            client.get(&raw_url).header(HOST, &raw_host).send(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        policy.batch_execute("ROLLBACK").await.unwrap();
        queued.await.unwrap();

        policy
            .batch_execute("BEGIN; LOCK TABLE public.content_blocklist IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        let response = client
            .get(&raw_url)
            .header(HOST, &raw_host)
            .send()
            .await
            .unwrap();
        policy.batch_execute("ROLLBACK").await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        policy
            .execute(
                "DELETE FROM public.content_blocklist WHERE (kind='id' AND value=$1)
             OR (kind='hash' AND value=$2) OR (kind='name' AND value='blocked-name')",
                &[&blocked_id, &blocked_hash],
            )
            .await
            .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn negotiates_redirect_bodies_without_overriding_explicit_exclusions() {
        for (accept, expected_type) in [
            (
                "text/html;q=0.8,text/plain;q=0.2",
                Some("text/html; charset=utf-8"),
            ),
            (
                "text/html;q=0,text/*;q=1",
                Some("text/plain; charset=utf-8"),
            ),
            ("text/plain;q=0,text/html;q=0,*/*;q=1", None),
            ("text/html,text/plain", Some("text/html; charset=utf-8")),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("accept", accept.parse().unwrap());
            let response =
                redirect_response(StatusCode::FOUND, "/next?a=1&b=2".to_owned(), &headers);
            assert_eq!(
                response
                    .headers()
                    .get("content-type")
                    .map(|value| value.to_str().unwrap()),
                expected_type
            );
            assert_eq!(response.headers()["vary"], "Accept");
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            if expected_type == Some("text/html; charset=utf-8") {
                assert!(
                    std::str::from_utf8(&body)
                        .unwrap()
                        .contains("/next?a=1&amp;b=2")
                );
            } else if expected_type.is_none() {
                assert!(body.is_empty());
            }
        }
    }

    #[test]
    fn resolves_longest_root_and_positional_apex_names() {
        let config = ServerConfig::new(
            "127.0.0.1:0",
            "example.com, deep.example.com",
            "http://127.0.0.1:1",
            ARNS_PROGRAM,
            ANT_PROGRAM,
            1,
        )
        .unwrap()
        .with_routing(None, Some("first,second"), 3600)
        .unwrap();
        let mut headers = HeaderMap::new();
        for (host, expected) in [
            ("example.com", Some("first")),
            ("deep.example.com", Some("second")),
            ("page.deep.example.com", Some("page")),
            ("www.deep.example.com", None),
            ("badexample.com", None),
        ] {
            headers.insert(HOST, host.parse().unwrap());
            assert_eq!(arns_name(&headers, &config).as_deref(), expected);
        }
    }

    fn identity_files() -> (PathBuf, PathBuf, [SigningKey; 2]) {
        let directory = tempfile::tempdir().unwrap().keep();
        eprintln!("identity fixture directory: {}", directory.display());
        let keys = [
            SigningKey::from_bytes(&[17; 32]),
            SigningKey::from_bytes(&[23; 32]),
        ];
        let mut entries = Vec::new();
        for (index, host) in ["example.com", "deep.example.com"].iter().enumerate() {
            let key_file = format!("{index}.json");
            fs::write(
                directory.join(&key_file),
                serde_json::to_vec(keys[index].to_keypair_bytes().as_slice()).unwrap(),
            )
            .unwrap();
            entries.push(serde_json::json!({
                "host": host,
                "wallet": bs58::encode(keys[index].verifying_key().as_bytes()).into_string(),
                "keypair_path": key_file,
            }));
        }
        let path = directory.join("identities.json");
        fs::write(&path, serde_json::to_vec(&entries).unwrap()).unwrap();
        (directory, path, keys)
    }

    fn identity_config() -> ServerConfig {
        ServerConfig::new(
            "127.0.0.1:0",
            "unused.invalid",
            "http://127.0.0.1:1",
            ARNS_PROGRAM,
            ANT_PROGRAM,
            4,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn isolates_hostname_metadata_and_cached_content_signatures() {
        let (directory, path, keys) = identity_files();
        let config = identity_config()
            .with_identities_file(&path, true, true)
            .unwrap();
        let mut gateway = Gateway::new(stream_limits()).unwrap();
        let verified = response_fixture(b"shared verified content");
        let id = verified.id.clone();
        Arc::get_mut(&mut gateway.cache)
            .unwrap()
            .get_mut()
            .unwrap()
            .insert(
                verified,
                gateway.config.cache_max_entries,
                gateway.config.cache_max_bytes,
            );
        let state = Arc::new(AppState {
            offsets: None,
            gateway,
            config,
            admission: Admission::new(4),
            diagnostic_permits: Semaphore::new(1),
            started_at: Instant::now(),
            indexing_status: Mutex::new(serde_json::Value::Null),
        });
        let app = Router::new()
            .route("/ar-io/info", get(serve_info))
            .route("/raw/{id}", get(serve_raw))
            .route("/{*path}", get(serve_path))
            .layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                sign_response,
            ))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        for (host, index) in [
            ("example.com", 0),
            ("PAGE.Example.Com:443", 0),
            ("DEEP.EXAMPLE.COM.:443", 1),
            ("page.deep.example.com", 1),
            ("example.com", 0),
        ] {
            let wallet = bs58::encode(keys[index].verifying_key().as_bytes()).into_string();
            let info: serde_json::Value = client
                .get(format!("{base}/ar-io/info"))
                .header(HOST, host)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(info["wallet"], wallet);
            assert_eq!(info["httpsig"]["solanaAddress"], wallet);
            let raw_host = format!(
                "{}.{}",
                sandbox_name(&decode_fixed::<32>(&id, "data ID").unwrap()),
                ["example.com", "deep.example.com"][index]
            );
            for method in [Method::GET, Method::HEAD] {
                let response = client
                    .request(method.clone(), format!("{base}/raw/{id}"))
                    .header(HOST, &raw_host)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let params = response.headers()["signature-input"]
                    .to_str()
                    .unwrap()
                    .strip_prefix("sig1=")
                    .unwrap();
                assert!(params.contains("\"@method\";req"));
                assert!(params.contains("\"@path\";req"));
                assert!(params.contains(&format!(
                    "keyid=\"ed25519:{}\"",
                    URL_SAFE_NO_PAD.encode(keys[index].verifying_key().as_bytes())
                )));
                let components = params
                    .split_once(");")
                    .unwrap()
                    .0
                    .strip_prefix('(')
                    .unwrap();
                let mut lines = Vec::new();
                for component in components.split_ascii_whitespace() {
                    let value = match component {
                        "\"@status\"" => response.status().as_u16().to_string(),
                        "\"@method\";req" => method.to_string(),
                        "\"@path\";req" => format!("/raw/{id}"),
                        header => response
                            .headers()
                            .get_all(header.trim_matches('"'))
                            .iter()
                            .map(|value| value.to_str().unwrap())
                            .collect::<Vec<_>>()
                            .join(", "),
                    };
                    lines.push(format!("{component}: {value}"));
                }
                lines.push(format!("\"@signature-params\": {params}"));
                let encoded = response.headers()["signature"]
                    .to_str()
                    .unwrap()
                    .strip_prefix("sig1=:")
                    .unwrap()
                    .strip_suffix(':')
                    .unwrap();
                let signature =
                    ed25519_dalek::Signature::from_slice(&STANDARD.decode(encoded).unwrap())
                        .unwrap();
                let signed = lines.join("\n");
                keys[index]
                    .verifying_key()
                    .verify_strict(signed.as_bytes(), &signature)
                    .unwrap();
                assert!(
                    keys[1 - index]
                        .verifying_key()
                        .verify_strict(signed.as_bytes(), &signature)
                        .is_err()
                );
                let bytes = response.bytes().await.unwrap();
                assert_eq!(
                    bytes.as_ref(),
                    if method == Method::HEAD {
                        b"".as_slice()
                    } else {
                        b"shared verified content".as_slice()
                    }
                );
            }
        }
        let redirect = client
            .get(format!("{base}/{id}"))
            .header(HOST, "deep.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(redirect.status(), StatusCode::FOUND);
        let target = Url::parse(redirect.headers()["location"].to_str().unwrap()).unwrap();
        assert!(target.host_str().unwrap().ends_with(".deep.example.com"));
        let unknown = client
            .get(format!("{base}/ar-io/info"))
            .header(HOST, "badexample.com")
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        let unsigned = client
            .get(format!("{base}/raw/{id}"))
            .header(HOST, "badexample.com")
            .send()
            .await
            .unwrap();
        assert!(!unsigned.headers().contains_key("signature"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn identity_files_reject_ambiguous_or_mismatched_keys_and_support_diagnostics() {
        let (directory, path, keys) = identity_files();
        let entries: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut invalid = entries.clone();
        invalid[1]["host"] = serde_json::json!("EXAMPLE.COM.");
        fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(
            identity_config()
                .with_identities_file(&path, true, true)
                .is_err()
        );
        invalid = entries.clone();
        invalid[0]["wallet"] = entries[1]["wallet"].clone();
        fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(
            identity_config()
                .with_identities_file(&path, true, true)
                .is_err()
        );
        fs::write(&path, serde_json::to_vec(&entries).unwrap()).unwrap();
        let mut corrupt = keys[0].to_keypair_bytes();
        corrupt[63] ^= 1;
        fs::write(
            directory.join("0.json"),
            serde_json::to_vec(corrupt.as_slice()).unwrap(),
        )
        .unwrap();
        assert!(
            identity_config()
                .with_identities_file(&path, true, true)
                .is_err()
        );
        invalid = entries;
        for entry in &mut invalid {
            entry["keypair_path"] = serde_json::json!("not-installed.json");
        }
        fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        let config = identity_config()
            .with_identities_file(&path, false, true)
            .unwrap()
            .with_routing(None, Some("first,second"), 3600)
            .unwrap();
        assert_eq!(
            config
                .diagnostic_target("https://deep.example.com/")
                .unwrap()
                .0,
            "second"
        );
        fs::write(&path, b"[]").unwrap();
        assert!(
            identity_config()
                .with_identities_file(&path, false, true)
                .is_err()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn public_cors_encoding_head_and_invalid_ids() {
        let gateway = Gateway::new(stream_limits()).unwrap();
        let mut verified = response_fixture(GZIP_HELLO);
        verified.content_encoding = Some("gzip".to_owned());
        let id = verified.id.clone();
        let etag = verified.etag.clone();
        let raw_host = format!(
            "{}.example.com",
            sandbox_name(&decode_fixed::<32>(&id, "data ID").unwrap())
        );
        gateway.cache.lock().unwrap().insert(
            verified,
            gateway.config.cache_max_entries,
            gateway.config.cache_max_bytes,
        );
        let state = Arc::new(AppState {
            offsets: None,
            gateway,
            config: ServerConfig::new(
                "127.0.0.1:0",
                "example.com",
                "http://127.0.0.1:1",
                ARNS_PROGRAM,
                ANT_PROGRAM,
                1,
            )
            .unwrap(),
            admission: Admission::new(1),
            diagnostic_permits: Semaphore::new(1),
            started_at: Instant::now(),
            indexing_status: Mutex::new(serde_json::Value::Null),
        });
        let app = Router::new()
            .route("/raw/{id}", get(serve_raw))
            .route("/{*path}", get(serve_path))
            .layer(middleware::from_fn(cors_response))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::new();
        let preflight = client
            .request(Method::OPTIONS, format!("{base}/unknown"))
            .header("origin", "https://example.test")
            .header("access-control-request-method", "GET")
            .header("access-control-request-headers", "Range, If-None-Match")
            .send()
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(preflight.headers()["access-control-allow-origin"], "*");
        assert_eq!(preflight.headers()["access-control-expose-headers"], "*");
        assert_eq!(
            preflight.headers()["access-control-allow-methods"],
            "GET,HEAD,PUT,PATCH,POST,DELETE"
        );
        assert_eq!(
            preflight.headers()["access-control-allow-headers"],
            "Range, If-None-Match"
        );
        assert_eq!(
            preflight.headers()["vary"],
            "Access-Control-Request-Headers"
        );
        assert!(preflight.bytes().await.unwrap().is_empty());

        let invalid = format!("{}B", "A".repeat(42));
        for (method, path, status) in [
            (
                Method::POST,
                format!("/raw/{id}"),
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            (Method::GET, "/unknown".to_owned(), StatusCode::NOT_FOUND),
            (Method::GET, "/raw/short".to_owned(), StatusCode::NOT_FOUND),
            (
                Method::GET,
                format!("/raw/{invalid}"),
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::GET,
                format!("/{invalid}/path"),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = client
                .request(method, format!("{base}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
            assert_eq!(response.headers()["access-control-allow-origin"], "*");
            assert_eq!(response.headers()["access-control-expose-headers"], "*");
        }
        let response = client
            .get(format!("{base}/raw/{id}"))
            .header(HOST, &raw_host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-encoding"], "gzip");
        assert_eq!(
            response.headers()["content-length"],
            GZIP_HELLO.len().to_string()
        );
        assert_eq!(
            response.headers()["cache-control"],
            "public, max-age=2592000, immutable"
        );
        assert_eq!(
            response.headers()["content-digest"],
            format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(GZIP_HELLO)))
        );
        assert_eq!(response.bytes().await.unwrap().as_ref(), GZIP_HELLO);
        let resumed = client
            .get(format!("{base}/raw/{id}"))
            .header(HOST, &raw_host)
            .header("range", "bytes=0-1,2-3")
            .header("if-range", "\"old\"")
            .send()
            .await
            .unwrap();
        assert_eq!(resumed.status(), StatusCode::OK);
        assert!(!resumed.headers().contains_key("content-range"));
        assert_eq!(resumed.bytes().await.unwrap().as_ref(), GZIP_HELLO);
        let head = client
            .head(format!("{base}/raw/{id}"))
            .header(HOST, &raw_host)
            .header("range", "bytes=0-1,2-3")
            .header("if-range", &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::PARTIAL_CONTENT);
        assert!(
            head.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("multipart/byteranges; boundary=")
        );
        assert_eq!(head.headers()["content-encoding"], "gzip");
        assert!(head.bytes().await.unwrap().is_empty());
        let conditional = client
            .get(format!("{base}/raw/{id}"))
            .header(HOST, &raw_host)
            .header("if-none-match", etag)
            .send()
            .await
            .unwrap();
        assert_eq!(conditional.status(), StatusCode::NOT_MODIFIED);
        for header in [
            "content-type",
            "content-encoding",
            "content-range",
            "content-length",
        ] {
            assert!(!conditional.headers().contains_key(header), "{header}");
        }
        assert!(conditional.bytes().await.unwrap().is_empty());
        let _permit = state.admission.acquire(RequestClass::Content).unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn keeps_verification_failures_distinct_from_missing_content() {
        let missing =
            anyhow::Error::new(crate::ContentNotFound).context("retrieving manifest target");
        let response = retrieval_error_response("missing", missing);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers()[CACHE_CONTROL],
            "public, max-age=60, must-revalidate"
        );
        let invalid = anyhow::anyhow!("chunk hash does not match data_path")
            .context("http://user:secret@127.0.0.1:1984/private-key <script>alert('x')</script>");
        let response = retrieval_error_response("invalid", invalid);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(
            response.headers()["content-type"],
            "text/html; charset=utf-8"
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("chunk hash does not match data_path"));
        assert!(
            !body.contains("127.0.0.1")
                && !body.contains("secret")
                && !body.contains("private-key")
        );
        assert!(!body.contains("<script>"));
        let unmatched = unmatched_response(&Method::GET, &"/unknown".parse().unwrap());
        assert!(!unmatched.headers().contains_key(CACHE_CONTROL));
    }

    #[tokio::test]
    async fn streams_encoded_multipart_and_releases_spool() {
        let mut limits = stream_limits();
        limits.stream_idle_timeout = Duration::from_secs(5);
        limits.stream_timeout = Duration::from_secs(30);
        let permits = Admission::new(1);
        let budget = Arc::new(SpoolBudget::new(GZIP_HELLO.len()));
        for (consume, expire) in [(true, false), (false, false), (false, true)] {
            let mut writer = ContentWriter::new(GZIP_HELLO.len(), 1, budget.clone())
                .await
                .unwrap();
            writer.write(GZIP_HELLO).await.unwrap();
            let (content, _) = writer.finish().await.unwrap();
            let mut verified = response_fixture(GZIP_HELLO);
            verified.bytes = content;
            verified.content_encoding = Some("gzip".to_owned());
            let mut headers = HeaderMap::new();
            headers.insert("range", "bytes=23-24, 99-,0-1,1-2".parse().unwrap());
            let response = verified_response(
                verified,
                None,
                &Method::GET,
                &headers,
                &limits,
                permits.acquire(RequestClass::Content).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
            assert!(!response.headers().contains_key("content-range"));
            assert_eq!(response.headers()["content-encoding"], "gzip");
            let boundary = response.headers()["content-type"]
                .to_str()
                .unwrap()
                .strip_prefix("multipart/byteranges; boundary=")
                .unwrap();
            let mut expected = Vec::new();
            for (start, end) in [(23, 24), (0, 1), (1, 2)] {
                expected.extend_from_slice(format!(
                    "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Range: bytes {start}-{end}/25\r\n\r\n"
                ).as_bytes());
                expected.extend_from_slice(&GZIP_HELLO[start..=end]);
                expected.extend_from_slice(b"\r\n");
            }
            expected.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
            assert_eq!(
                response.headers()["content-length"],
                expected.len().to_string()
            );
            assert!(permits.acquire(RequestClass::Content).is_err());
            assert!(
                ContentWriter::new(GZIP_HELLO.len(), 1, budget.clone())
                    .await
                    .is_err()
            );
            if consume {
                assert_eq!(
                    axum::body::to_bytes(response.into_body(), expected.len())
                        .await
                        .unwrap()
                        .as_ref(),
                    expected
                );
            } else if expire {
                tokio::time::pause();
                tokio::task::yield_now().await;
                tokio::time::advance(limits.stream_idle_timeout).await;
                tokio::task::yield_now().await;
                assert!(
                    axum::body::to_bytes(response.into_body(), expected.len())
                        .await
                        .is_err()
                );
                tokio::time::resume();
            } else {
                drop(response);
            }
            let _permit = permits.acquire(RequestClass::Content).unwrap();
            drop(
                ContentWriter::new(GZIP_HELLO.len(), 1, budget.clone())
                    .await
                    .unwrap(),
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn builds_verified_arns_response_headers() {
        let bytes = b"hello".to_vec();
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let digest_url = URL_SAFE_NO_PAD.encode(digest);
        let verified = VerifiedData {
            bytes: bytes.into(),
            cache_hit: false,
            id: "3F_yldqW_zt6Ci_47w-7O76lPpegpu1rs7H2iyultVY".to_owned(),
            block_height: 1_118_819,
            block_hash: None,
            stable_anchor: true,
            content_type: "text/html; charset=utf-8".to_owned(),
            content_encoding: None,
            content_length: 5,
            etag: format!("\"{digest_url}\""),
            sha256: super::super::hex(&digest),
            indexing_root: None,
        };
        let resolution = Resolution {
            name: "lolcchekc".to_owned(),
            basename: "lolcchekc".to_owned(),
            record: "@".to_owned(),
            resolved_id: verified.id.clone(),
            ttl: 3600,
            ant_id: "H8Pya8AGbnt39Em7Zy5EHiXGY1MEuV5MpSM2JXzNYYY3".to_owned(),
            limit: 100,
            index: 0,
            resolved_at: 1,
            expires_at: StreamInstant::now() + Duration::from_secs(3600),
        };
        let config = ServerConfig::new(
            "127.0.0.1:0",
            "ar.mrx.im",
            "http://127.0.0.1:1",
            ARNS_PROGRAM,
            ANT_PROGRAM,
            8,
        )
        .unwrap();
        let response = verified_response(
            verified.clone(),
            Some(&resolution),
            &Method::GET,
            &HeaderMap::new(),
            &stream_limits(),
            Admission::new(1).acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap();
        let head = verified_response(
            verified.clone(),
            Some(&resolution),
            &Method::HEAD,
            &HeaderMap::new(),
            &stream_limits(),
            Admission::new(1).acquire(RequestClass::Arns).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(head.status(), response.status());
        assert_eq!(head.headers(), response.headers());
        let headers = response.headers();
        assert_eq!(headers["content-type"], "text/html; charset=utf-8");
        assert_eq!(headers["content-length"], "5");
        assert_eq!(headers["x-ar-io-verified"], "true");
        assert_eq!(headers["cache-control"], "public, max-age=3600");
        let composite = format!("\"{digest_url}.{}\"", resolution.resolved_id);
        assert_eq!(headers["etag"], composite.as_str());
        for (validator, status) in [
            (format!("\"{digest_url}\""), StatusCode::OK),
            (composite, StatusCode::NOT_MODIFIED),
        ] {
            let mut conditional = HeaderMap::new();
            conditional.insert("if-none-match", validator.parse().unwrap());
            let response = verified_response(
                verified.clone(),
                Some(&resolution),
                &Method::GET,
                &conditional,
                &stream_limits(),
                Admission::new(1).acquire(RequestClass::Content).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), status);
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        let aged = verified_response(
            verified.clone(),
            Some(&resolution),
            &Method::GET,
            &HeaderMap::new(),
            &stream_limits(),
            Admission::new(1).acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(aged.headers()[CACHE_CONTROL], "public, max-age=3540");

        let mut host_headers = HeaderMap::new();
        host_headers.insert(HOST, "lolcchekc.ar.mrx.im:3000".parse().unwrap());
        assert_eq!(arns_name(&host_headers, &config).unwrap(), "lolcchekc");
        let id = decode_fixed::<32>(&verified.id, "data ID").unwrap();
        let label = sandbox_name(&id);
        host_headers.insert(HOST, format!("{label}.ar.mrx.im").parse().unwrap());
        assert_eq!(request_sandbox_id(&host_headers, &config), Some(id));
        // Same ID bits with nonzero trailing padding is not a canonical label.
        let alias = format!("{}{}", &label[..51], (label.as_bytes()[51] + 1) as char);
        host_headers.insert(HOST, format!("{alias}.ar.mrx.im").parse().unwrap());
        assert_eq!(request_sandbox_id(&host_headers, &config), None);
    }

    #[tokio::test]
    async fn declares_only_decodable_encodings_matching_the_body() {
        let gzip = Content::from(GZIP_HELLO.to_vec());
        let plain = Content::from(b"hello".to_vec());
        for (tagged, body, expected) in [
            ("gzip", &gzip, Some("gzip")),
            (" GZIP ", &gzip, Some("gzip")),
            ("gzip", &plain, None),
            ("zstd", &plain, None),
            ("br", &plain, Some("br")),
            ("gzip, br", &gzip, None),
            ("x-custom", &plain, None),
        ] {
            assert_eq!(
                served_content_encoding(tagged, body).await.unwrap(),
                expected,
                "{tagged}"
            );
        }
        let empty = Content::from(Vec::new());
        assert_eq!(
            served_content_encoding("gzip", &empty).await.unwrap(),
            Some("gzip")
        );
    }

    #[test]
    fn manifest_cache_is_digest_scoped_and_bounded() {
        let mut cache = ManifestCache::default();
        let mut manifest = response_fixture(b"first manifest");
        let target = ManifestResolution {
            id: URL_SAFE_NO_PAD.encode([1; 32]),
            fallback: false,
        };
        cache.insert(&manifest, "index.html", Some(target.clone()));
        cache.insert(&manifest, "missing", None);
        assert_eq!(
            cache.get(&manifest, "index.html"),
            Some(Some(target.clone()))
        );
        assert_eq!(cache.get(&manifest, "missing"), Some(None));
        assert_eq!(cache.get(&manifest, "other"), None);
        manifest.etag = response_fixture(b"changed manifest").etag;
        assert_eq!(cache.get(&manifest, "index.html"), None);
        cache.insert(&manifest, "index.html", None);
        assert_eq!(cache.get(&manifest, "index.html"), Some(None));
        assert_eq!(cache.get(&manifest, "missing"), None);
        for index in 0..MAX_CACHED_MANIFEST_PATHS {
            manifest.id = index.to_string();
            cache.insert(&manifest, "index.html", Some(target.clone()));
        }
        assert!(cache.paths <= MAX_CACHED_MANIFEST_PATHS);
        assert_eq!(cache.get(&manifest, "index.html"), Some(Some(target)));
        manifest.id = response_fixture(b"first manifest").id;
        assert_eq!(cache.get(&manifest, "index.html"), None);
    }

    #[test]
    fn resolves_manifests_and_encodes_sandbox_hosts() {
        const INDEX_ID: &str = "cG7Hdi_iTQPoEYgQJFqJ8NMpN4KoZ-vH_j7pG4iP7NI";
        const PATH_ID: &str = "fZ4d7bkCAUiXSfo3zFsPiQvpLVKVtXUKB6kiLNt2XVQ";
        const FALLBACK_ID: &str = "0543SMRGYuGKTaqLzmpOyK4AxAB96Fra2guHzYxjRGo";
        assert!(is_manifest_content_type(
            "application/x.arweave-manifest+json; charset=utf-8"
        ));
        let v1 = format!(
            r#"{{"manifest":"arweave/paths","version":"0.1.0","index":{{"path":"index.html"}},"paths":{{"index.html":{{"id":"{INDEX_ID}"}},"css/style.css":{{"id":"{PATH_ID}"}}}}}}"#
        );
        assert_eq!(
            resolve_manifest(v1.as_bytes(), "").unwrap().unwrap().id,
            INDEX_ID
        );
        assert_eq!(
            resolve_manifest(v1.as_bytes(), "css/style.css/")
                .unwrap()
                .unwrap()
                .id,
            PATH_ID
        );
        assert!(
            resolve_manifest(v1.as_bytes(), "missing")
                .unwrap()
                .is_none()
        );

        let v2 = format!(
            r#"{{"manifest":"arweave/paths","version":"0.2.0","index":{{"id":"{INDEX_ID}"}},"fallback":{{"id":"{FALLBACK_ID}"}},"paths":{{}}}}"#
        );
        assert_eq!(
            resolve_manifest(v2.as_bytes(), "").unwrap().unwrap().id,
            INDEX_ID
        );
        let fallback = resolve_manifest(v2.as_bytes(), "missing").unwrap().unwrap();
        assert_eq!(fallback.id, FALLBACK_ID);
        assert!(fallback.fallback);

        let missing_index = format!(
            r#"{{"manifest":"arweave/paths","version":"0.1.0","index":"0","paths":{{"0":{{"id":"{PATH_ID}"}}}}}}"#
        );
        assert!(
            resolve_manifest(missing_index.as_bytes(), "")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            resolve_manifest(missing_index.as_bytes(), "0")
                .unwrap()
                .unwrap()
                .id,
            PATH_ID
        );
        assert!(
            resolve_manifest(
                br#"{"manifest":"arweave/paths","version":"0.2.0","index":{"id":"bad"},"paths":{}}"#,
                ""
            )
            .is_err()
        );

        let id =
            decode_fixed::<32>("TB2wJyKrPnkAW79DAwlJYwpgdHKpijEJWQfcwX715Co", "data ID").unwrap();
        assert_eq!(
            sandbox_name(&id),
            "jqo3ajzcvm7hsac3x5bqgckjmmfga5dsvgfdcckza7omc7xv4qva"
        );
    }

    #[tokio::test]
    async fn if_range_requires_a_matching_strong_validator() {
        let limits = stream_limits();
        let permits = Admission::new(1);
        let etag = response_fixture(b"hello").etag;
        let weak = format!("W/{etag}");
        for (range, validator, partial) in [
            ("bytes=1-3", etag.as_str(), true),
            ("bytes=1-3", "\"old\"", false),
            ("bytes=1-3", weak.as_str(), false),
            ("bytes=99-", "\"old\"", false),
            ("bytes=1-3", "Wed, 01 Jan 2020 00:00:00 GMT", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("range", range.parse().unwrap());
            headers.insert("if-range", validator.parse().unwrap());
            let response = verified_response(
                response_fixture(b"hello"),
                None,
                &Method::GET,
                &headers,
                &limits,
                permits.acquire(RequestClass::Content).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(
                response.status(),
                if partial {
                    StatusCode::PARTIAL_CONTENT
                } else {
                    StatusCode::OK
                },
                "{range} / {validator}"
            );
            assert_eq!(response.headers().contains_key("content-range"), partial);
            let bytes = axum::body::to_bytes(response.into_body(), 5).await.unwrap();
            assert_eq!(
                bytes.as_ref(),
                if partial {
                    b"ell".as_slice()
                } else {
                    b"hello".as_slice()
                }
            );
        }
    }

    #[tokio::test]
    async fn range_units_and_digests_match_the_selected_representation() {
        let limits = stream_limits();
        let permits = Admission::new(1);
        let expected_digest = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(b"hello")));
        for (range, conditional, if_range, status, representation_digest) in [
            ("items=0-1", false, false, StatusCode::OK, false),
            ("BYTES=1-3", false, false, StatusCode::PARTIAL_CONTENT, true),
            (
                "bytes=9-",
                false,
                false,
                StatusCode::RANGE_NOT_SATISFIABLE,
                true,
            ),
            ("bytes=bad", false, false, StatusCode::BAD_REQUEST, true),
            ("=0-1", false, false, StatusCode::BAD_REQUEST, true),
            ("bytes=1-3", true, false, StatusCode::NOT_MODIFIED, true),
            ("bytes=1-3", false, true, StatusCode::OK, false),
        ] {
            let verified = response_fixture(b"hello");
            let mut headers = HeaderMap::new();
            headers.insert("range", range.parse().unwrap());
            if conditional {
                headers.insert("if-none-match", verified.etag.parse().unwrap());
            }
            if if_range {
                headers.insert("if-range", "\"old\"".parse().unwrap());
            }
            let response = verified_response(
                verified,
                None,
                &Method::GET,
                &headers,
                &limits,
                permits.acquire(RequestClass::Content).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), status, "{range}");
            let (present, absent) = if representation_digest {
                ("repr-digest", "content-digest")
            } else {
                ("content-digest", "repr-digest")
            };
            assert_eq!(response.headers()[present], expected_digest, "{range}");
            assert!(!response.headers().contains_key(absent), "{range}");
            let bytes = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            if status == StatusCode::OK {
                assert_eq!(bytes.as_ref(), b"hello");
            } else if status == StatusCode::PARTIAL_CONTENT {
                assert_eq!(bytes.as_ref(), b"ell");
            }
        }
    }

    #[tokio::test]
    async fn head_matches_encoded_get_without_holding_stream_capacity() {
        let limits = stream_limits();
        let permits = Admission::new(1);
        let mut verified = response_fixture(GZIP_HELLO);
        verified.content_encoding = Some("gzip".to_owned());
        for (range, conditional) in [
            (None, false),
            (Some("bytes=1-3"), false),
            (Some("bytes=1-3,7-8"), false),
            (Some("bytes=99-"), false),
            (Some("bytes=bad"), false),
            (Some("bytes=1-3"), true),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(range) = range {
                headers.insert("range", range.parse().unwrap());
            }
            if conditional {
                headers.insert("if-none-match", verified.etag.parse().unwrap());
            }
            let head = verified_response(
                verified.clone(),
                None,
                &Method::HEAD,
                &headers,
                &limits,
                permits.acquire(RequestClass::Content).unwrap(),
            )
            .await
            .unwrap();
            let get = verified_response(
                verified.clone(),
                None,
                &Method::GET,
                &headers,
                &limits,
                permits.acquire(RequestClass::Content).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(head.status(), get.status());
            assert_eq!(head.headers(), get.headers());
            assert!(
                axum::body::to_bytes(head.into_body(), 0)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn preserves_uploaded_json_content_types() {
        let limits = stream_limits();
        let permits = Admission::new(1);
        for content_type in ["application/json", "application/json; charset=us-ascii"] {
            let mut verified = response_fixture(br#"{"name":"example"}"#);
            verified.content_type = content_type.to_owned();
            let response = verified_response(
                verified,
                None,
                &Method::GET,
                &HeaderMap::new(),
                &limits,
                permits.acquire(RequestClass::Content).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(response.headers()["content-type"], content_type);
            assert_eq!(
                axum::body::to_bytes(response.into_body(), 1024)
                    .await
                    .unwrap()
                    .as_ref(),
                br#"{"name":"example"}"#,
            );
        }
    }

    #[tokio::test]
    async fn unstable_data_is_labelled_and_cached_briefly() {
        let limits = stream_limits();
        let permits = Admission::new(1);
        for (stable, label, cache_control) in [
            (true, "true", "public, max-age=2592000, immutable"),
            (false, "false", "public, max-age=43200"),
        ] {
            let mut verified = response_fixture(b"hello");
            verified.stable_anchor = stable;
            let response = verified_response(
                verified,
                None,
                &Method::GET,
                &HeaderMap::new(),
                &limits,
                permits.acquire(RequestClass::Content).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(response.headers()["x-ar-io-stable"], label);
            assert_eq!(response.headers()[CACHE_CONTROL], cache_control);
        }
    }
    #[tokio::test]
    async fn serves_single_ranges_and_etag_conditionals() {
        let limits = stream_limits();
        let permits = Admission::new(1);
        let verified = || response_fixture(b"hello");

        let mut headers = HeaderMap::new();
        headers.insert("range", "bytes=1-3".parse().unwrap());
        let response = verified_response(
            verified(),
            None,
            &Method::GET,
            &headers,
            &limits,
            permits.acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(response.headers()["accept-ranges"], "bytes");
        assert_eq!(response.headers()["content-range"], "bytes 1-3/5");
        assert_eq!(response.headers()["content-length"], "3");
        assert_eq!(
            response.headers()["cache-control"],
            "public, max-age=2592000, immutable"
        );
        assert_eq!(
            &axum::body::to_bytes(response.into_body(), 3).await.unwrap()[..],
            b"ell"
        );

        headers.clear();
        headers.insert("if-none-match", verified().etag.parse().unwrap());
        let response = verified_response(
            verified(),
            None,
            &Method::GET,
            &headers,
            &limits,
            permits.acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert!(!response.headers().contains_key("content-length"));
        assert!(!response.headers().contains_key("content-type"));
        assert!(
            axum::body::to_bytes(response.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );

        headers.clear();
        headers.insert("range", "bytes=5-".parse().unwrap());
        let response = verified_response(
            verified(),
            None,
            &Method::GET,
            &headers,
            &limits,
            permits.acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(response.headers()["content-range"], "bytes */5");

        assert_eq!(parse_byte_ranges("bytes=-2", 5), Ok(vec![(3, 4)]));
        assert_eq!(
            parse_byte_ranges("bytes=1-2,4-5", 5),
            Ok(vec![(1, 2), (4, 4)])
        );
        let maximum = format!("bytes={}", vec!["0-0"; MAX_BYTE_RANGES].join(","));
        assert_eq!(
            parse_byte_ranges(&maximum, 1).unwrap(),
            vec![(0, 0); MAX_BYTE_RANGES]
        );
        assert_eq!(
            parse_byte_ranges(&format!("{maximum},0-0"), 1),
            Err(ByteRangeError::Unsatisfiable)
        );
        assert_eq!(
            parse_byte_ranges(&" ".repeat(MAX_RANGE_HEADER_BYTES + 1), 1),
            Err(ByteRangeError::Malformed)
        );
    }

    #[tokio::test]
    async fn builds_chunk_json_raw_and_conditional_responses() {
        let limits = stream_limits();
        let permits = Admission::new(1);
        let verified = || {
            (
                Arc::new(VerifiedChunk {
                    bytes: b"hello".to_vec().into(),
                    chunk: "aGVsbG8".to_owned(),
                    data_path: "data-path".to_owned(),
                    tx_path: "tx-path".to_owned(),
                    data_root: "data-root".to_owned(),
                    data_size: 5,
                    start_offset: 100,
                    relative_start_offset: 2,
                    read_offset: 102,
                    tx_start_offset: 98,
                    source_host: "arweave.net".to_owned(),
                }),
                false,
            )
        };

        let response = chunk_response(
            verified(),
            false,
            None,
            &HeaderMap::new(),
            &limits,
            permits.acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "public, max-age=30");
        assert_eq!(
            response.headers()["content-type"],
            "application/json; charset=utf-8"
        );
        assert_eq!(response.headers()["x-ar-io-chunk-host"], "arweave.net");
        let etag = response.headers()["etag"].clone();
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            &body[..],
            br#"{"chunk":"aGVsbG8","data_path":"data-path","tx_path":"tx-path","packing":"unpacked"}"#
        );

        let response = chunk_response(
            verified(),
            true,
            None,
            &HeaderMap::new(),
            &limits,
            permits.acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["content-type"],
            "application/octet-stream"
        );
        assert_eq!(response.headers()["x-arweave-chunk-data-path"], "data-path");
        assert_eq!(response.headers()["x-arweave-chunk-data-root"], "data-root");
        assert_eq!(response.headers()["x-arweave-chunk-start-offset"], "100");
        assert_eq!(
            response.headers()["x-arweave-chunk-relative-start-offset"],
            "2"
        );
        assert_eq!(response.headers()["x-arweave-chunk-read-offset"], "102");
        assert_eq!(response.headers()["x-arweave-chunk-tx-data-size"], "5");
        assert_eq!(response.headers()["x-arweave-chunk-tx-path"], "tx-path");
        assert_eq!(response.headers()["x-arweave-chunk-tx-start-offset"], "98");
        assert_eq!(
            &axum::body::to_bytes(response.into_body(), 5).await.unwrap()[..],
            b"hello"
        );

        let mut headers = HeaderMap::new();
        headers.insert("if-none-match", etag);
        let response = chunk_response(
            verified(),
            false,
            None,
            &headers,
            &limits,
            permits.acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        for header in [
            "content-type",
            "content-encoding",
            "content-range",
            "content-length",
        ] {
            assert!(!response.headers().contains_key(header), "{header}");
        }
        assert!(!response.headers().contains_key("cache-control"));
        assert!(
            axum::body::to_bytes(response.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
    }

    async fn spooled_body(limits: &Config, permits: &Admission, budget: Arc<SpoolBudget>) -> Body {
        let mut writer = ContentWriter::new(5, 1, budget).await.unwrap();
        writer.write(b"hello").await.unwrap();
        let (content, _) = writer.finish().await.unwrap();
        content_body(
            content.slice(1..4).unwrap(),
            limits,
            permits.acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn spooled_response_releases_resources_on_drop_and_completion() {
        let limits = stream_limits();
        let permits = Admission::new(1);
        let budget = Arc::new(SpoolBudget::new(5));
        for cancel in [true, false] {
            let body = spooled_body(&limits, &permits, budget.clone()).await;
            let snapshot = permits.snapshot(Duration::ZERO).unwrap();
            assert_eq!(snapshot["stats"]["content"]["current"], 1);
            assert_eq!(
                permits.acquire(RequestClass::Content).unwrap_err().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert!(ContentWriter::new(5, 1, budget.clone()).await.is_err());
            if cancel {
                drop(body);
            } else {
                assert_eq!(&axum::body::to_bytes(body, 3).await.unwrap()[..], b"ell");
            }
            let snapshot = permits.snapshot(Duration::ZERO).unwrap();
            assert_eq!(snapshot["stats"]["content"]["current"], 0);
            assert_eq!(snapshot["stats"]["content"]["retained_started"], 0);
            let _permit = permits.acquire(RequestClass::Content).unwrap();
            drop(ContentWriter::new(5, 1, budget.clone()).await.unwrap());
        }
    }

    #[tokio::test]
    async fn idle_deadline_reclaims_unpolled_spooled_response() {
        let mut limits = stream_limits();
        limits.stream_idle_timeout = Duration::from_secs(5);
        limits.stream_timeout = Duration::from_secs(30);
        let permits = Admission::new(1);
        let budget = Arc::new(SpoolBudget::new(5));
        let body = spooled_body(&limits, &permits, budget.clone()).await;
        tokio::time::pause();
        tokio::task::yield_now().await;
        tokio::time::advance(limits.stream_idle_timeout).await;
        let _permit = tokio::time::timeout(
            Duration::from_millis(1),
            Arc::clone(&permits.shared).acquire_owned(),
        )
        .await
        .unwrap()
        .unwrap();
        drop(ContentWriter::new(5, 1, budget).await.unwrap());
        assert!(axum::body::to_bytes(body, 3).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn active_body_reads_reset_idle_but_not_total_deadline() {
        let mut limits = stream_limits();
        limits.stream_idle_timeout = Duration::from_secs(5);
        limits.stream_timeout = Duration::from_secs(7);
        let permits = Admission::new(1);
        let mut body = content_body(
            vec![42; RESPONSE_CHUNK_BYTES * 3].into(),
            &limits,
            permits.acquire(RequestClass::Content).unwrap(),
        )
        .await
        .unwrap();
        for elapsed in [0, 4] {
            tokio::time::advance(Duration::from_secs(elapsed)).await;
            let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                .await
                .unwrap()
                .unwrap();
            let chunk = frame.into_data().unwrap();
            assert!(chunk.len() <= RESPONSE_CHUNK_BYTES);
            assert!(chunk.iter().all(|byte| *byte == 42));
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(permits.acquire(RequestClass::Content).is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        let _permit = permits.acquire(RequestClass::Content).unwrap();
        assert!(
            axum::body::to_bytes(body, RESPONSE_CHUNK_BYTES)
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
mod signing_tests {
    use super::*;
    use ed25519_dalek::Signature;

    #[test]
    fn signs_response_and_request_components_and_rejects_tampering() {
        let key = SigningKey::from_bytes(&[17; 32]);
        let signer = HttpSigner {
            key_id: format!(
                "ed25519:{}",
                URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
            ),
            key,
            bind_request: true,
        };
        let mut response = Response::builder()
            .status(206)
            .header("repr-digest", "sha-256=:YWJj:")
            .header("x-ar-io-verified", "true")
            .body(Body::empty())
            .unwrap();
        DataOffsets {
            root: [7; 32],
            data_size: 567,
            content_type: None,
            item: None,
            weave: Some((1234, 567)),
        }
        .add_headers(response.headers_mut());
        signer.sign(&mut response, &Method::GET, "/raw/id").unwrap();
        let params = response.headers()["signature-input"]
            .to_str()
            .unwrap()
            .strip_prefix("sig1=")
            .unwrap();
        let encoded = response.headers()["signature"]
            .to_str()
            .unwrap()
            .strip_prefix("sig1=:")
            .unwrap()
            .strip_suffix(':')
            .unwrap();
        let signature = Signature::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();
        let base = format!(
            "\"@status\": 206\n\"repr-digest\": sha-256=:YWJj:\n\"x-ar-io-root-arweave-data-size\": 567\n\"x-ar-io-root-arweave-start-offset\": 1234\n\"x-ar-io-verified\": true\n\"@method\";req: GET\n\"@path\";req: /raw/id\n\"@signature-params\": {params}"
        );
        let public = signer.key.verifying_key();
        public.verify_strict(base.as_bytes(), &signature).unwrap();
        for (before, after) in [
            ("206", "200"),
            ("YWJj", "YWJk"),
            ("1234", "1235"),
            ("567", "568"),
            ("true", "false"),
            ("GET", "HEAD"),
            ("/raw/id", "/raw/other"),
        ] {
            assert!(
                public
                    .verify_strict(base.replacen(before, after, 1).as_bytes(), &signature)
                    .is_err()
            );
        }
        let mut ordinary = Response::new(Body::empty());
        ordinary
            .headers_mut()
            .insert("signature", "untrusted".parse().unwrap());
        signer
            .sign(&mut ordinary, &Method::GET, "/ar-io/info")
            .unwrap();
        assert!(!ordinary.headers().contains_key("signature"));
        assert!(!ordinary.headers().contains_key("signature-input"));
    }

    #[test]
    fn signs_all_arns_headers_and_rejects_tampering() {
        let key = SigningKey::from_bytes(&[17; 32]);
        let signer = HttpSigner {
            key_id: format!(
                "ed25519:{}",
                URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
            ),
            key,
            bind_request: true,
        };
        for name in [
            "x-arns-name",
            "x-arns-resolved-id",
            "x-arns-ttl-seconds",
            "x-arns-ant-program-id",
            "x-arns-ant-id",
            "x-arns-basename",
            "x-arns-record",
            "x-arns-resolved-at",
            "x-arns-undername-limit",
            "x-arns-record-index",
        ] {
            let mut response = Response::builder()
                .header(name, "original")
                .body(Body::empty())
                .unwrap();
            signer.sign(&mut response, &Method::GET, "/").unwrap();
            let params = response.headers()["signature-input"]
                .to_str()
                .unwrap()
                .strip_prefix("sig1=")
                .unwrap();
            let encoded = response.headers()["signature"]
                .to_str()
                .unwrap()
                .strip_prefix("sig1=:")
                .unwrap()
                .strip_suffix(':')
                .unwrap();
            let signature = Signature::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();
            let base = format!(
                "\"@status\": 200\n\"{name}\": original\n\"@method\";req: GET\n\"@path\";req: /\n\"@signature-params\": {params}"
            );
            let public = signer.key.verifying_key();
            public.verify_strict(base.as_bytes(), &signature).unwrap();
            assert!(
                public
                    .verify_strict(base.replace("original", "tampered").as_bytes(), &signature)
                    .is_err(),
                "{name} was not protected"
            );
        }
    }

    #[test]
    fn rejects_mismatched_wallet_and_corrupted_keypair() {
        let config = || {
            ServerConfig::new(
                "127.0.0.1:0",
                "example.com",
                "http://127.0.0.1:1",
                "2yCUx5edFvUrkibYaUa2ZXWyx9kuJkS8CwyzsgHPWdZZ",
                "2MWexMHfMhGJwMHv9Qm9YAVCqjUFUJwDJAysW4oCUGk5",
                1,
            )
            .unwrap()
        };
        let key = SigningKey::from_bytes(&[17; 32]);
        let wallet = bs58::encode(key.verifying_key().as_bytes()).into_string();
        let mut bytes = key.to_keypair_bytes();
        assert!(
            config()
                .with_signing("example.com", "wrong-wallet", &bytes, true)
                .is_err()
        );
        bytes[63] ^= 1;
        assert!(
            config()
                .with_signing("example.com", &wallet, &bytes, true)
                .is_err()
        );
    }
}
