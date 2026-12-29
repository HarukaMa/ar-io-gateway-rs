use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, stream};
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::json;
use solana_pubkey::Pubkey;
use tokio::{
    net::TcpListener,
    sync::{OnceCell, Semaphore},
    time::{Instant, timeout_at},
};

use super::{
    arweave_upload::{ArweaveJwk, ArweaveReportSink, SeedConfig},
    assessor::{GatewayAssessor, client},
    cranker::EpochCranker,
    http::{Metrics, ObserverHttp},
    now_ms,
    report::{
        ObserverReport, REPORT_FORMAT_VERSION, aggregate_gateway_observations,
        failed_gateway_summary_from_report, write_atomic,
    },
    scheduler::{ObservationState, composite_entropy},
    solana::{
        EpochParams, GatewayHosts, GatewayRegistrySlot, SolanaObserverClient,
        build_observation_bitmap, resolve_observation_gateway_count, select_arns_names,
    },
    solana_submit::{self, SolanaContractReportSink},
};

pub const USAGE: &str = "ar-io-observer [--dry-run | --live] [--once] [--listen 127.0.0.1:5050] [--data-dir DIR] [--observer-wallet ADDRESS]
Defaults to dry-run. Set OBSERVER_WALLET or run every entry in AR_IO_IDENTITIES_FILE.
--live or OBSERVER_LIVE=true uploads and submits reports. Requires Solana keys and ARWEAVE_UPLOAD_KEY_FILE or ARWEAVE_UPLOAD_JWK.
Report lookup uses ARWEAVE_GRAPHQL_URL (default https://arweave.net). Uploads use ARWEAVE_UPLOAD_URL (default ARWEAVE_URL).
ENABLE_EPOCH_CRANKING=true also cranks epochs in live mode with SOLANA_KEYPAIR_PATH or SOLANA_PRIVATE_KEY.";

#[derive(Deserialize)]
struct Identity {
    host: String,
    wallet: String,
    keypair_path: Option<PathBuf>,
}

impl Identity {
    fn data_dir(&self, base: &Path, multiple: bool) -> PathBuf {
        if multiple {
            base.join(&self.host)
        } else {
            base.to_owned()
        }
    }

    fn contract(&self, rpc: &SolanaObserverClient) -> Result<LiveObserver> {
        let address = self.wallet.parse().context("invalid observer wallet")?;
        let key = if self.host.is_empty() {
            solana_submit::load_observer_keypair(Some(address))?
        } else {
            // A global key override must not replace the selected file entry's key.
            let path = self
                .keypair_path
                .as_deref()
                .context("missing keypair_path")?;
            solana_submit::key_from_file(path, Some(address))?
        };
        Ok(LiveObserver {
            address,
            contract: SolanaContractReportSink::new(rpc.clone(), key),
            uploaded: None,
        })
    }
}

fn identities_from_file(path: &Path) -> Result<Vec<Identity>> {
    let mut entries: Vec<Identity> =
        serde_json::from_slice(&fs::read(path).context("cannot read AR_IO_IDENTITIES_FILE")?)
            .context("invalid AR_IO_IDENTITIES_FILE")?;
    ensure!(!entries.is_empty(), "empty AR_IO_IDENTITIES_FILE");
    let mut hosts = BTreeSet::new();
    for entry in &mut entries {
        ensure!(!entry.wallet.trim().is_empty(), "missing observer wallet");
        ensure!(
            entry.host.len() <= 253
                && entry.host.split('.').all(|part| !part.is_empty()
                    && part.len() <= 63
                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
            "invalid identity host"
        );
        ensure!(
            hosts.insert(entry.host.to_ascii_lowercase()),
            "duplicate identity host"
        );
        if let Some(key) = &mut entry.keypair_path {
            *key = path.parent().unwrap_or(Path::new(".")).join(&*key);
        }
    }
    Ok(entries)
}

pub struct ObserverConfig {
    pub once: bool,
    pub live: bool,
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    identities: Vec<Identity>,
    pub rpc: Url,
    pub arweave: Url,
    pub gateway_assessment_concurrency: usize,
}

impl ObserverConfig {
    pub fn from_env() -> Result<Self> {
        let mut wallet = env::var("OBSERVER_WALLET").ok().filter(|s| !s.is_empty());
        let mut listen = env::var("OBSERVER_LISTEN").unwrap_or_else(|_| "127.0.0.1:5050".into());
        let mut data_dir = env::var("OBSERVER_DATA_DIR")
            .or_else(|_| env::var("AR_IO_DATA_DIR"))
            .unwrap_or_else(|_| "data".into());
        let mut once = false;
        let mut mode = None;
        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--dry-run" | "--live" => {
                    let live = arg == "--live";
                    ensure!(
                        mode.is_none_or(|m| m == live),
                        "--dry-run conflicts with --live"
                    );
                    mode = Some(live);
                }
                "--once" => once = true,
                "--listen" => listen = args.next().context(USAGE)?,
                "--data-dir" => data_dir = args.next().context(USAGE)?,
                "--observer-wallet" => wallet = Some(args.next().context(USAGE)?),
                _ => bail!("unknown option {arg}\n{USAGE}"),
            }
        }
        let live = mode.unwrap_or_else(|| env::var("OBSERVER_LIVE").is_ok_and(|s| s == "true"));
        let identities = match wallet {
            Some(wallet) => {
                ensure!(!wallet.trim().is_empty(), "missing observer wallet");
                vec![Identity {
                    host: String::new(),
                    wallet,
                    keypair_path: None,
                }]
            }
            None => identities_from_file(Path::new(
                &env::var_os("AR_IO_IDENTITIES_FILE").context(USAGE)?,
            ))?,
        };
        let gateway_assessment_concurrency = env::var("GATEWAY_ASSESSMENT_CONCURRENCY")
            .unwrap_or_else(|_| "10".into())
            .parse()?;
        ensure!(
            (1..=128).contains(&gateway_assessment_concurrency),
            "GATEWAY_ASSESSMENT_CONCURRENCY must be 1..128"
        );
        Ok(Self {
            once,
            listen: listen.parse()?,
            data_dir: data_dir.into(),
            identities,
            live,
            gateway_assessment_concurrency,
            rpc: env::var("SOLANA_RPC_URL")
                .unwrap_or_else(|_| "https://api.mainnet-beta.solana.com".into())
                .parse()?,
            arweave: env::var("ARWEAVE_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:1984".into())
                .parse()?,
        })
    }
}

fn build_report(state: &ObservationState) -> ObserverReport {
    ObserverReport {
        format_version: REPORT_FORMAT_VERSION,
        observer_address: state.observer_address.clone(),
        epoch_index: state.epoch_index,
        epoch_start_timestamp: state.epoch_start_timestamp,
        epoch_end_timestamp: state.epoch_end_timestamp,
        epoch_start_height: state.epoch_start_height,
        generated_at: now_ms() as u64 / 1000,
        gateway_assessments: state
            .expected_wallets
            .iter()
            .map(|(host, wallets)| {
                let observations = state
                    .gateway_observations
                    .get(host)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                (
                    host.clone(),
                    aggregate_gateway_observations(observations, wallets),
                )
            })
            .collect(),
    }
}

fn finalize_dry_run(
    state: &ObservationState,
    reports: &Path,
    slots: &[GatewayRegistrySlot],
    active: u32,
    start_seconds: i64,
) -> Result<Vec<u8>> {
    let gateways =
        resolve_observation_gateway_count(slots, active, start_seconds, state.epoch_index)?;
    let report = build_report(state);
    let failed = failed_gateway_summary_from_report(&report);
    let bitmap = build_observation_bitmap(&gateways.addresses, &failed, gateways.gateway_count)?;
    let epoch = report.epoch_index;
    let path = reports.join(format!("epoch-{epoch}.json"));
    let bytes = report.to_json()?;
    let summary = json!({
        "epochIndex": epoch, "observerAddress": report.observer_address,
        "activeGatewayCount": gateways.gateway_count, "failedGateways": failed,
        "bitmapHex": crate::hex(&bitmap), "reportPath": path,
    });
    write_atomic(&path, &bytes)?;
    write_atomic(
        &reports.join(format!("epoch-{epoch}-dry-run.json")),
        &serde_json::to_vec(&summary)?,
    )?;
    Ok(bytes)
}

async fn drain_due(
    state: &mut ObservationState,
    assessor: &GatewayAssessor,
    concurrency: usize,
    permits: &Semaphore,
    directory: &Path,
) -> Result<()> {
    let now = now_ms();
    let mut due: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for task in &state.pending_observations {
        if task.scheduled_at <= now as f64 {
            due.entry(task.fqdn.clone())
                .or_default()
                .push(task.id.clone());
        }
    }
    if due.is_empty() {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_millis((state.drop_at() - now).max(0) as u64);
    let entropy = &state.entropy;
    let prescribed = &state.prescribed_names;
    let chosen = &state.chosen_names;
    let wallets = &state.expected_wallets;
    // A backlog may include several samples for one host; keep those sequential.
    let mut work = stream::iter(due)
        .map(|(host, ids)| async move {
            let mut results = Vec::new();
            for id in ids {
                let probe = async {
                    let _permit = permits.acquire().await.expect("assessment semaphore open");
                    assessor
                        .assess(&host, &wallets[&host], prescribed, chosen, entropy)
                        .await
                };
                let Ok(result) = timeout_at(deadline, probe).await else {
                    break;
                };
                results.push((id, result));
            }
            (host, results)
        })
        .buffer_unordered(concurrency);
    while let Some((host, results)) = work.next().await {
        for (id, assessment) in results {
            state.pending_observations.retain(|o| o.id != id);
            state
                .gateway_observations
                .entry(host.clone())
                .or_default()
                .push(assessment);
        }
    }
    drop(work);
    state.apply_deadlines(now_ms());
    state.save(directory)
}

struct LiveObserver {
    address: Pubkey,
    contract: SolanaContractReportSink,
    uploaded: Option<(ObserverReport, String)>,
}

struct IdentityRunner {
    wallet: String,
    directory: PathBuf,
    reports: PathBuf,
    state: Option<ObservationState>,
    live: Option<LiveObserver>,
    skipped_epoch: Option<u64>,
    primary: Option<ObserverHttp>,
}

struct SharedEpoch {
    params: EpochParams,
    entropy: [u8; 32],
    assessor: GatewayAssessor,
    hosts: OnceCell<GatewayHosts>,
    prescribed: OnceCell<Vec<String>>,
    arns_names: OnceCell<Vec<String>>,
}

struct Shared {
    rpc: SolanaObserverClient,
    upload: Option<ArweaveReportSink>,
    permits: Semaphore,
    config: ObserverConfig,
}

impl IdentityRunner {
    fn new(
        identity: &Identity,
        base: PathBuf,
        shared: &Shared,
        primary: Option<ObserverHttp>,
    ) -> Result<Self> {
        let live = shared
            .config
            .live
            .then(|| identity.contract(&shared.rpc))
            .transpose()?;
        let directory = base.join("observer");
        let reports = base.join("reports");
        fs::create_dir_all(&directory)?;
        fs::create_dir_all(&reports)?;
        let state = ObservationState::load(&directory)?;
        if let Some(saved) = &state {
            ensure!(
                saved.observer_address == identity.wallet,
                "observer wallet changed; choose another data directory"
            );
        }
        if let Some(http) = &primary {
            let latest = fs::read_dir(&reports)?
                .filter_map(|entry| {
                    let name = entry.ok()?.file_name().into_string().ok()?;
                    name.strip_prefix("epoch-")?
                        .strip_suffix(".json")?
                        .parse::<u64>()
                        .ok()
                })
                .max();
            if let Some(epoch) = latest {
                let bytes = fs::read(reports.join(format!("epoch-{epoch}.json")))?;
                let report = ObserverReport::from_json(&bytes)?;
                if report.observer_address == identity.wallet {
                    http.publish(bytes);
                }
            }
        }
        Ok(Self {
            wallet: identity.wallet.clone(),
            directory,
            reports,
            state,
            live,
            skipped_epoch: None,
            primary,
        })
    }

    async fn cycle(&mut self, shared: &Shared, epoch: &SharedEpoch) -> Result<()> {
        let index = epoch.params.active_epoch_index;
        if self.skipped_epoch == Some(index) {
            return Ok(());
        }
        if self.state.as_ref().is_some_and(|s| s.epoch_index != index) {
            self.state = None;
            if let Some(live) = &mut self.live {
                live.uploaded = None;
            }
        }
        let rpc = &shared.rpc;
        if let Some(live) = &self.live {
            let status = rpc
                .get_epoch_observation_status(index, &live.address)
                .await?;
            if !status.prescribed || status.already_observed || !status.window_open {
                let reason = if !status.prescribed {
                    "not prescribed"
                } else if status.already_observed {
                    "already observed"
                } else {
                    "window closed"
                };
                eprintln!("Observer {} skipping epoch {index}: {reason}", self.wallet);
                if status.already_observed
                    && let Some(state) = &mut self.state
                {
                    state.report_submitted = true;
                    state.save(&self.directory)?;
                }
                self.skipped_epoch = Some(index);
                return Ok(());
            }
        }
        if self.state.is_none() {
            let entropy = composite_entropy(&self.directory, &epoch.entropy)?;
            let hosts = epoch
                .hosts
                .get_or_try_init(|| rpc.fetch_gateway_hosts())
                .await?;
            let state = ObservationState::new(
                &epoch.params,
                self.wallet.clone(),
                hosts.expected_wallets.clone(),
                entropy,
                epoch.entropy,
            )?;
            state.save(&self.directory)?;
            self.state = Some(state);
        }
        let state = self.state.as_mut().unwrap();
        if state.submission_deadline_exceeded {
            return Ok(());
        }
        if state.report_submitted {
            // Only reopen a dry-run result, never a previously confirmed live submission.
            if self.live.is_none()
                || !self
                    .reports
                    .join(format!("epoch-{index}-dry-run.json"))
                    .try_exists()?
            {
                self.skipped_epoch = Some(index);
                return Ok(());
            }
            state.report_submitted = false;
            state.save(&self.directory)?;
        }
        let now = now_ms();
        if now >= state.drop_at() {
            state.apply_deadlines(now);
            state.save(&self.directory)?;
            if state.submission_deadline_exceeded {
                return Ok(());
            }
        }
        if !state.pending_observations.is_empty() && state.prescribed_names.is_empty() {
            enum PrescribedLookup {
                Empty,
                Error(anyhow::Error),
            }
            let prescribed = match epoch
                .prescribed
                .get_or_try_init(|| async {
                    match rpc.fetch_prescribed_names(index).await {
                        Ok(names) if names.is_empty() => Err(PrescribedLookup::Empty),
                        Ok(names) => Ok(names),
                        Err(error) => Err(PrescribedLookup::Error(error)),
                    }
                })
                .await
            {
                Ok(names) => names,
                Err(PrescribedLookup::Empty) => return Ok(()),
                Err(PrescribedLookup::Error(error)) => return Err(error),
            };
            if state.chosen_names.is_empty() {
                let names = epoch
                    .arns_names
                    .get_or_try_init(|| rpc.fetch_arns_names())
                    .await?;
                state.chosen_names = select_arns_names(names, &state.entropy, 8);
            }
            state.prescribed_names.clone_from(prescribed);
            state.save(&self.directory)?;
        }
        if (now as f64) < state.window_start {
            return Ok(());
        }
        if !state.pending_observations.is_empty() {
            drain_due(
                state,
                &epoch.assessor,
                shared.config.gateway_assessment_concurrency,
                &shared.permits,
                &self.directory,
            )
            .await?;
        }
        if !state.pending_observations.is_empty()
            || (now_ms() as f64) < state.window_end
            || state.submission_deadline_exceeded
        {
            return Ok(());
        }
        let bytes = if let Some(live) = &mut self.live {
            let status = rpc
                .get_epoch_observation_status(index, &live.address)
                .await?;
            if !status.prescribed || status.already_observed || !status.window_open {
                return Ok(());
            }
            state.apply_deadlines(now_ms());
            if state.submission_deadline_exceeded {
                return state.save(&self.directory);
            }
            if live.uploaded.is_none() {
                let report = build_report(state);
                let upload = shared.upload.as_ref().context("missing live report sink")?;
                live.uploaded = Some(upload.save_report(report, &self.reports).await?);
            }
            // Retry a failed Solana submission without paying for another upload.
            let (report, id) = live.uploaded.as_ref().unwrap();
            let Some(signature) = live.contract.save_report(report, id).await? else {
                return Ok(());
            };
            eprintln!(
                "Observer {} submitted epoch {index}: report {id}, signature {signature}",
                self.wallet
            );
            report.to_json()?
        } else {
            let epoch = rpc.fetch_epoch(index).await?;
            let slots = rpc.fetch_gateway_registry().await?;
            state.apply_deadlines(now_ms());
            if state.submission_deadline_exceeded {
                return state.save(&self.directory);
            }
            finalize_dry_run(
                state,
                &self.reports,
                &slots,
                epoch.active_gateway_count,
                epoch.start_timestamp,
            )?
        };
        state.report_submitted = true;
        state.save(&self.directory)?;
        self.skipped_epoch = Some(index);
        if let Some(http) = &self.primary {
            http.publish(bytes);
        }
        Ok(())
    }
}

pub struct ContinuousObserver {
    shared: Shared,
    client: Client,
    http: ObserverHttp,
    runners: Vec<IdentityRunner>,
    epoch: Option<SharedEpoch>,
    cranker: Option<EpochCranker>,
}

impl ContinuousObserver {
    pub fn new(config: ObserverConfig) -> Result<Self> {
        let client = client()?;
        let upload = if config.live {
            let wallet = ArweaveJwk::from_env()?
                .context("live mode requires ARWEAVE_UPLOAD_KEY_FILE or ARWEAVE_UPLOAD_JWK")?;
            let graphql_url = match env::var("ARWEAVE_GRAPHQL_URL") {
                Ok(value) => value.parse()?,
                Err(env::VarError::NotPresent) => "https://arweave.net".parse()?,
                Err(e) => return Err(e.into()),
            };
            let upload_url = match env::var("ARWEAVE_UPLOAD_URL") {
                Ok(value) => value.parse()?,
                Err(env::VarError::NotPresent) => config.arweave.clone(),
                Err(e) => return Err(e.into()),
            };
            Some(ArweaveReportSink::with_client(
                client.clone(),
                graphql_url,
                upload_url,
                wallet,
                Some(SeedConfig::default()),
            ))
        } else {
            None
        };
        Self::with_client(config, client, upload)
    }

    fn with_client(
        config: ObserverConfig,
        client: Client,
        upload: Option<ArweaveReportSink>,
    ) -> Result<Self> {
        let shared = Shared {
            rpc: SolanaObserverClient::new(client.clone(), config.rpc.clone()),
            upload,
            permits: Semaphore::new(config.gateway_assessment_concurrency),
            config,
        };
        let config = &shared.config;
        let identities = &config.identities;
        let http = ObserverHttp::new(identities[0].wallet.clone(), identities.len(), config.live);
        let mut runners = Vec::new();
        let mut wallets = BTreeSet::new();
        for identity in identities {
            ensure!(
                !config.live || wallets.insert(&identity.wallet),
                "duplicate live observer wallet"
            );
            let base = identity.data_dir(&config.data_dir, identities.len() > 1);
            runners.push(
                IdentityRunner::new(
                    identity,
                    base,
                    &shared,
                    runners.is_empty().then(|| http.clone()),
                )
                .with_context(|| format!("cannot initialize observer {}", identity.wallet))?,
            );
        }
        Ok(Self {
            shared,
            client,
            http,
            runners,
            epoch: None,
            cranker: None,
        })
    }

    async fn cycle(&mut self) -> Result<()> {
        let shared = &self.shared;
        let params = shared.rpc.fetch_epoch_params().await?;
        let index = params.active_epoch_index;
        if self
            .epoch
            .as_ref()
            .is_none_or(|epoch| epoch.params.active_epoch_index != index)
        {
            let account = shared.rpc.fetch_epoch(index).await?;
            if !account.prescriptions_done {
                return Ok(());
            }
            let entropy = account.shared_entropy();
            self.epoch = Some(SharedEpoch {
                params,
                entropy,
                assessor: GatewayAssessor::new(
                    self.client.clone(),
                    &shared.config.rpc,
                    shared.config.arweave.clone(),
                    entropy,
                )?,
                hosts: OnceCell::new(),
                prescribed: OnceCell::new(),
                arns_names: OnceCell::new(),
            });
        }
        let epoch = self.epoch.as_ref().unwrap();
        let work = self.runners.iter_mut().map(|runner| async move {
            runner
                .cycle(shared, epoch)
                .await
                .with_context(|| format!("observer {}", runner.wallet))
        });
        let mut errors = Vec::new();
        for outcome in futures_util::future::join_all(work).await {
            if let Err(e) = outcome {
                errors.push(format!("{e:#}"));
            }
        }
        ensure!(errors.is_empty(), "{}", errors.join("; "));
        Ok(())
    }

    fn update_metrics(&self) {
        let mut metrics = Metrics {
            last_cycle: now_ms() / 1000,
            epoch: self
                .epoch
                .as_ref()
                .map_or(0, |epoch| epoch.params.active_epoch_index),
            ..Default::default()
        };
        for state in self.runners.iter().filter_map(|r| r.state.as_ref()) {
            metrics.pending += state.pending_observations.len();
            for observation in state.gateway_observations.values().flatten() {
                metrics.completed += 1;
                metrics.failures += usize::from(!observation.pass);
            }
        }
        self.http.update(metrics);
    }

    async fn cycles(&mut self) -> Result<()> {
        let mut cycles = tokio::time::interval(Duration::from_secs(30));
        cycles.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            cycles.tick().await;
            let result = self.cycle().await;
            self.update_metrics();
            if self.shared.config.once {
                return result;
            }
            if let Err(e) = result {
                eprintln!("Observer cycle failed: {e:#}");
            }
        }
    }

    pub fn with_cranker_from_env(mut self) -> Result<Self> {
        self.cranker = EpochCranker::from_env(
            self.shared.config.live,
            self.shared.rpc.clone(),
            self.http.cranker.clone(),
        )?;
        Ok(self)
    }

    pub async fn run(mut self) -> Result<()> {
        let listener = TcpListener::bind(self.shared.config.listen).await?;
        let mode = if self.shared.config.live {
            "Live"
        } else {
            "Dry-run"
        };
        eprintln!(
            "{mode} observer listening on {} ({} identities)",
            listener.local_addr()?,
            self.runners.len()
        );
        let (cancel, cancelled) = tokio::sync::watch::channel(false);
        let worker = self
            .cranker
            .take()
            .map(|worker| tokio::spawn(worker.run(cancelled)));
        let router = self.http.clone().router();
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let mut server = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = shutdown.await;
                })
                .await
        });
        let (result, server_done) = tokio::select! {
            result = self.cycles() => (result, false),
            result = shutdown_signal() => (result, false),
            result = &mut server => (result.map_err(anyhow::Error::from).and_then(|r| Ok(r?)), true),
        };
        let _ = stop.send(());
        let _ = cancel.send(true);
        if let Some(worker) = worker {
            worker.await?;
        }
        for runner in &self.runners {
            if let Some(state) = &runner.state {
                state.save(&runner.directory)?;
            }
        }
        if !server_done {
            tokio::time::timeout(Duration::from_secs(5), server).await???;
        }
        result
    }
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = term.recv() => (),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observer::{
        report::{GatewayAssessment, OwnershipAssessment},
        solana::{BITMAP_BYTES, EpochParams},
    };

    use crate::observer::solana::{
        ARIO_GAR_PROGRAM_ID, epoch_pda, epoch_settings_pda, gateway_pda, gateway_registry_pda,
    };
    use axum::{
        Json, Router,
        routing::{get, post},
    };
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use ed25519_dalek::{Signature, SigningKey};
    use serde_json::Value;
    use std::sync::{Arc, Mutex};

    #[test]
    fn all_identities_resolve_relative_paths_without_opening_keys() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("identities.json");
        fs::write(&path, br#"[{"host":"example.test","wallet":"first"},{"host":"other.test","wallet":"second","keypair_path":"absent"}]"#)?;
        let identities = identities_from_file(&path)?;
        assert_eq!(identities.len(), 2);
        assert_eq!(identities[0].wallet, "first");
        assert_eq!(identities[1].keypair_path, Some(dir.path().join("absent")));
        assert_eq!(identities[0].data_dir(dir.path(), false), dir.path());
        let config = fixture_config(dir.path(), identities, "http://127.0.0.1:1".parse()?, false);
        let observer = ContinuousObserver::new(config)?;
        assert_eq!(
            observer.runners[0].directory,
            dir.path().join("example.test/observer")
        );
        assert_eq!(
            observer.runners[1].reports,
            dir.path().join("other.test/reports")
        );
        assert!(observer.runners.iter().all(|r| r.live.is_none()));
        fs::write(&path, br#"[{"host":"..","wallet":"first"}]"#)?;
        assert!(identities_from_file(&path).is_err());
        Ok(())
    }

    #[test]
    fn live_file_entry_requires_a_matching_keypair() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("key");
        let mut identity = Identity {
            host: "example.test".into(),
            wallet: Pubkey::new_from_array([1; 32]).to_string(),
            keypair_path: None,
        };
        let rpc = SolanaObserverClient::new(client()?, "http://127.0.0.1:1".parse()?);
        assert!(identity.contract(&rpc).is_err());
        identity.keypair_path = Some(path.clone());
        assert!(identity.contract(&rpc).is_err());
        let key = SigningKey::from_bytes(&[7; 32]);
        fs::write(path, serde_json::to_vec(&key.to_keypair_bytes()[..])?)?;
        assert!(identity.contract(&rpc).is_err());
        Ok(())
    }

    fn fixture_config(
        dir: &Path,
        identities: Vec<Identity>,
        url: Url,
        live: bool,
    ) -> ObserverConfig {
        ObserverConfig {
            once: true,
            live,
            listen: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.to_owned(),
            identities,
            rpc: url.clone(),
            arweave: url,
            gateway_assessment_concurrency: 2,
        }
    }

    fn account(data: Vec<u8>) -> Value {
        json!({"owner":ARIO_GAR_PROGRAM_ID.to_string(),"data":[STANDARD.encode(data),"base64"],"executable":false})
    }

    async fn rpc(Json(req): Json<Value>) -> Json<Value> {
        let program = ARIO_GAR_PROGRAM_ID;
        let params = &req["params"];
        let result = match req["method"].as_str().unwrap() {
            "getAccountInfo" => {
                let (settings, settings_bump) = epoch_settings_pda(&program).unwrap();
                let (epoch, bump) = epoch_pda(&program, 42).unwrap();
                let data = if params[0] == settings.to_string() {
                    let mut data = vec![0; 170];
                    data[..8].copy_from_slice(&[55, 100, 247, 91, 249, 175, 16, 171]);
                    data[40..48].copy_from_slice(&86400i64.to_le_bytes());
                    data[61] = 43;
                    data[69..77].copy_from_slice(&(now_ms() / 1000 - 42 * 86400).to_le_bytes());
                    data[166] = settings_bump;
                    data
                } else if params[0] == epoch.to_string() {
                    let mut data = vec![0; 9408];
                    data[..8].copy_from_slice(&[93, 83, 120, 89, 151, 138, 152, 108]);
                    data[8] = 42;
                    data[16] = 1;
                    data[24..32].copy_from_slice(&i64::MAX.to_le_bytes());
                    data[112] = 1;
                    data[124] = 3;
                    data[129] = 1;
                    data[130] = bump;
                    for (slot, seed) in [7, 8, 9].into_iter().enumerate() {
                        let start = 6132 + 32 * slot;
                        data[start..start + 32].copy_from_slice(
                            SigningKey::from_bytes(&[seed; 32])
                                .verifying_key()
                                .as_bytes(),
                        );
                    }
                    data[9396] = 4;
                    data
                } else {
                    assert_eq!(
                        params[0],
                        gateway_registry_pda(&program).unwrap().0.to_string()
                    );
                    let mut data = vec![0; 168056];
                    data[..8].copy_from_slice(&[207, 115, 197, 33, 28, 106, 182, 209]);
                    data[40] = 1;
                    data[48..80].fill(5);
                    data
                };
                json!({"value":account(data)})
            }
            "getMultipleAccounts" => {
                let (_, bump) = gateway_pda(&program, &Pubkey::new_from_array([5; 32])).unwrap();
                let mut data = vec![210, 132, 162, 254, 10, 224, 45, 86];
                data.extend_from_slice(&[5; 32]);
                data.extend_from_slice(&[0; 4]);
                data.extend_from_slice(&4u32.to_le_bytes());
                data.extend_from_slice(b"host");
                data.extend_from_slice(
                    &[0; 3 + 8 + 16 + 1 + 8 + 1 + 86 + 12 + 2 + 4 + 1 + 32 + 16],
                );
                data.extend_from_slice(&[bump, 1, 1, 0]);
                data.resize(964, 0);
                json!({"value":[account(data)]})
            }
            "getRecentPrioritizationFees" => json!([]),
            "getLatestBlockhash" => {
                json!({"value":{"blockhash":bs58::encode([1;32]).into_string(),"lastValidBlockHeight":100}})
            }
            "simulateTransaction" => json!({"value":{"err":null,"unitsConsumed":100000}}),
            "getSignatureStatuses" => {
                json!({"value":[{"err":null,"confirmationStatus":"confirmed"}]})
            }
            _ => panic!("unexpected RPC {req}"),
        };
        Json(json!({"jsonrpc":"2.0","id":1,"result":result}))
    }

    #[tokio::test]
    async fn live_only_prescribed_observer_schedules_uploads_and_submits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut entries = vec![];
        for seed in [7, 8, 9, 10] {
            let key = SigningKey::from_bytes(&[seed; 32]);
            let file = format!("key-{seed}");
            fs::write(
                dir.path().join(&file),
                serde_json::to_vec(&key.to_keypair_bytes()[..])?,
            )?;
            entries.push(json!({"host":format!("h{seed}.test"),"wallet":Pubkey::new_from_array(key.verifying_key().to_bytes()).to_string(),"keypair_path":file}));
        }
        let path = dir.path().join("identities.json");
        fs::write(&path, serde_json::to_vec(&entries)?)?;
        let identities = identities_from_file(&path)?;
        let uploads = Arc::new(Mutex::new(Vec::new()));
        let submitted = Arc::new(Mutex::new(Vec::new()));
        let saved = uploads.clone();
        let sent = submitted.clone();
        let graphql_url = crate::observer::arweave_upload::tests::mock(Router::new().route(
            "/graphql",
            post(|| async { Json(json!({"data":{"transactions":{"edges":[]}}})) }),
        ))
        .await?;
        let routes = Router::new()
            .route(
                "/tx_anchor",
                get(|| async { URL_SAFE_NO_PAD.encode([8; 48]) }),
            )
            .route("/price/{size}", get(|| async { "456" }))
            .route(
                "/tx",
                post(move |Json(tx): Json<Value>| {
                    let saved = saved.clone();
                    async move {
                        saved.lock().unwrap().push(tx);
                    }
                }),
            )
            .route(
                "/",
                post(move |Json(req): Json<Value>| {
                    let sent = sent.clone();
                    async move {
                        if req["method"] != "sendTransaction" {
                            return rpc(Json(req)).await;
                        }
                        let wire = STANDARD.decode(req["params"][0].as_str().unwrap()).unwrap();
                        let signature = bs58::encode(&wire[1..65]).into_string();
                        sent.lock().unwrap().push(wire);
                        Json(json!({"jsonrpc":"2.0","id":1,"result":signature}))
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url: Url = format!("http://{}", listener.local_addr()?).parse()?;
        let server = tokio::spawn(async move { axum::serve(listener, routes).await });
        let client = Client::builder().no_proxy().build()?;
        let config = fixture_config(dir.path(), identities, url.clone(), true);
        let upload = ArweaveReportSink::with_client(
            client.clone(),
            graphql_url,
            url,
            crate::observer::arweave_upload::tests::wallet(),
            None,
        );
        let mut observer = ContinuousObserver::with_client(config, client, Some(upload))?;
        for (runner, seed) in observer.runners.iter().zip([1u8, 2]) {
            fs::write(runner.directory.join("local-seed"), [seed; 32])?;
        }
        observer.cycle().await?;
        for skipped in &observer.runners[2..] {
            assert_eq!(skipped.skipped_epoch, Some(42));
            assert!(ObservationState::load(&skipped.directory)?.is_none());
        }
        let epoch = observer.epoch.as_ref().unwrap();
        let names: Vec<_> = (0..32).map(|i| format!("name{i:02}")).collect();
        epoch.prescribed.set(vec!["prescribed".into()]).unwrap();
        epoch.arns_names.set(names).unwrap();
        observer.cycle().await?;
        let epoch = observer.epoch.as_ref().unwrap();
        // Upstream RandomArnsNamesSource for this epoch and the two local seeds.
        let choices = [[4, 10, 3, 22, 18, 17, 5, 26], [9, 6, 23, 14, 26, 7, 24, 29]]
            .map(|indices| indices.map(|i| format!("name{i:02}")));
        for (runner, chosen) in observer.runners.iter().zip(&choices) {
            let state = runner.state.as_ref().unwrap();
            assert_eq!(state.prescribed_names, ["prescribed"]);
            assert_eq!(state.shared_entropy, epoch.entropy);
            assert_eq!(
                state.entropy,
                composite_entropy(&runner.directory, &epoch.entropy)?
            );
            assert_eq!(&state.chosen_names, chosen);
        }

        observer.epoch = None;
        for runner in &mut observer.runners[..2] {
            runner.state = ObservationState::load(&runner.directory)?;
        }
        observer.cycle().await?;
        for (runner, chosen) in observer.runners.iter().zip(choices) {
            assert_eq!(runner.state.as_ref().unwrap().chosen_names, chosen);
        }
        for (runner, pass) in observer.runners[..2].iter_mut().zip([true, false]) {
            let state = runner.state.as_mut().unwrap();
            assert_eq!(state.pending_observations.len(), 3);
            state.pending_observations.clear();
            state.window_start = 0.;
            state.window_end = 1.;
            state.gateway_observations.insert(
                "host".into(),
                vec![GatewayAssessment {
                    pass,
                    ..Default::default()
                }],
            );
        }
        observer.cycle().await?;
        observer.cycle().await?;

        let mut report_paths = BTreeSet::new();
        let mut reports = Vec::new();
        for (runner, seed) in observer.runners[..2].iter().zip([7u8, 8]) {
            let base = dir.path().join(format!("h{seed}.test"));
            assert_eq!(runner.directory, base.join("observer"));
            assert_eq!(runner.reports, base.join("reports"));
            let report_path = runner.reports.join("epoch-42.json");
            assert!(!runner.reports.join("epoch-42-dry-run.json").exists());
            assert!(report_paths.insert(report_path.clone()));
            let report = ObserverReport::from_json(&fs::read(&report_path)?)?;
            assert_eq!(report.observer_address, runner.wallet);
            assert!(
                ObservationState::load(&runner.directory)?
                    .unwrap()
                    .report_submitted
            );
            reports.push(report);
        }
        assert_eq!(report_paths.len(), 2);
        assert!(reports[0].gateway_assessments["host"].rounds[0].pass);
        assert!(!reports[1].gateway_assessments["host"].rounds[0].pass);

        let uploads = uploads.lock().unwrap();
        let wires = submitted.lock().unwrap();
        assert_eq!((uploads.len(), wires.len()), (2, 2));
        let report_ids: BTreeSet<_> = uploads
            .iter()
            .map(|tx| tx["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(report_ids.len(), 2);
        let tag_name = URL_SAFE_NO_PAD.encode("AR-IO-Observer-Address");
        let mut upload_observers = BTreeMap::new();
        for tx in uploads.iter() {
            let id = tx["id"].as_str().unwrap();
            let tag = tx["tags"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tag| tag["name"].as_str() == Some(tag_name.as_str()))
                .unwrap();
            let address =
                String::from_utf8(URL_SAFE_NO_PAD.decode(tag["value"].as_str().unwrap())?)?;
            upload_observers.insert(id.to_owned(), address);
        }
        assert_eq!(upload_observers.len(), 2);
        let mut wire_reports = BTreeSet::new();
        let mut submitted_wallets = BTreeSet::new();
        for wire in wires.iter() {
            assert_eq!(wire[0], 1);
            let ix = &wire[wire.len() - 425..];
            assert_eq!(&ix[..8], &[211, 24, 3, 224, 44, 64, 165, 119]);
            assert_eq!(&ix[8..16], &42u64.to_le_bytes());
            let report_id = URL_SAFE_NO_PAD.encode(&ix[393..]);
            assert!(wire_reports.insert(report_id.clone()));
            let address = upload_observers
                .get(&report_id)
                .with_context(|| format!("wire report id {report_id} has no upload"))?;
            let runner_index = observer.runners[..2]
                .iter()
                .position(|runner| runner.wallet.as_str() == address.as_str())
                .with_context(|| format!("upload observer {address} is not a runner"))?;
            let runner = &observer.runners[runner_index];
            assert!(submitted_wallets.insert(runner.wallet.clone()));
            let seed = [7u8, 8][runner_index];
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .verify_strict(&wire[65..], &Signature::from_bytes(wire[1..65].try_into()?))?;
            let report =
                ObserverReport::from_json(&fs::read(runner.reports.join("epoch-42.json"))?)?;
            assert_eq!(report.observer_address, runner.wallet);
        }
        assert_eq!(wire_reports, report_ids);
        assert_eq!(
            submitted_wallets,
            observer.runners[..2]
                .iter()
                .map(|runner| runner.wallet.clone())
                .collect()
        );
        server.abort();
        Ok(())
    }

    #[test]
    fn dry_run_writes_majority_report_and_registry_order_bitmap() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let slots: Vec<_> = (0..2)
            .map(|i| GatewayRegistrySlot {
                operator: Pubkey::new_from_array([i + 1; 32]),
                start_timestamp: 2,
                status: 0,
                slot_index: i.into(),
            })
            .collect();
        let a = slots[0].operator.to_string();
        let b = slots[1].operator.to_string();
        let mut state = ObservationState::new(
            &EpochParams {
                active_epoch_index: 9,
                epoch_start_ms: 100_000,
                epoch_end_ms: 86_500_000,
                epoch_start_height: 0,
            },
            "observer".into(),
            BTreeMap::from([
                ("a.test".into(), vec![a.clone()]),
                ("b.test".into(), vec![b.clone()]),
            ]),
            [1; 32],
            [2; 32],
        )?;
        let pass = GatewayAssessment {
            ownership_assessment: OwnershipAssessment {
                expected_wallets: vec![b.clone()],
                observed_wallet: Some(b),
                pass: true,
                ..Default::default()
            },
            pass: true,
            ..Default::default()
        };
        state
            .gateway_observations
            .insert("b.test".into(), vec![pass; 2]);
        state.pending_observations.clear();
        let bytes = finalize_dry_run(&state, dir.path(), &slots, 2, 100)?;
        assert_eq!(bytes, fs::read(dir.path().join("epoch-9.json"))?);
        let report = ObserverReport::from_json(&bytes)?;
        assert!(report.gateway_assessments["b.test"].pass);
        assert!(!report.gateway_assessments["a.test"].pass);
        let summary: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.path().join("epoch-9-dry-run.json"))?)?;
        assert_eq!(summary["failedGateways"], json!([a]));
        assert_eq!(
            summary["bitmapHex"],
            format!("02{}", "00".repeat(BITMAP_BYTES - 1))
        );
        assert_eq!(summary["activeGatewayCount"], 2);
        assert_eq!(summary["epochIndex"], 9);
        Ok(())
    }
}
