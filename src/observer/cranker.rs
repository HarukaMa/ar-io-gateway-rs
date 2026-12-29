//! Live-only epoch progression and bounded maintenance for the observer.
use super::{
    cranker_proto::*,
    now_ms,
    solana::{
        EncodedAccount, EpochAccount, EpochSettings, OBSERVATION, ObservationAccount,
        ProgramAccount, SolanaObserverClient, epoch_pda, gateway_registry_pda, observation_pda,
    },
    solana_submit::{
        Instruction, MAX_PRICE, MIN_PRICE, address, key_from_base58, key_from_file,
        priority_fee_from_slots, set_compute_unit_limit, set_compute_unit_price,
    },
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use k256::elliptic_curve::zeroize::Zeroizing;
use parking_lot::Mutex;
use rsa::rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use solana_pubkey::Pubkey;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    env,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::watch,
    time::{Instant, sleep, timeout},
};

const DEFAULT_CU: u32 = 400_000;
const LIFECYCLE_CU: u32 = 1_000_000;
const SLOT_HASHES: &str = "SysvarS1otHashes111111111111111111111111111";
const SYSVAR_OWNER: Pubkey = Pubkey::from_str_const("Sysvar1111111111111111111111111111111111111");

fn newest_slot_hash(data: &[u8], context: u64) -> Result<u64> {
    // SlotHashes is a newest-first bincode Vec<(u64, Hash)>.
    ensure!(data.len() >= 8, "missing SlotHashes count");
    let count = u64::from_le_bytes(data[..8].try_into()?);
    ensure!(
        (1..=512).contains(&count) && data.len() == 8 + count as usize * 40,
        "invalid SlotHashes count or length"
    );
    let mut previous = context;
    for entry in data[8..].chunks_exact(40) {
        let slot = u64::from_le_bytes(entry[..8].try_into()?);
        ensure!(slot < previous, "invalid SlotHashes slot order");
        previous = slot;
    }
    Ok(u64::from_le_bytes(data[8..16].try_into()?))
}

fn stale_lookup_slot(value: &Value, slot: u64) -> bool {
    let message = format!("Program log: {slot} is not a recent slot");
    value["err"]["InstructionError"] == json!([2, "InvalidInstructionData"])
        && value["logs"]
            .as_array()
            .is_some_and(|logs| logs.iter().any(|log| log == &message))
}

fn simulated_units(value: &Value, max_cu: u32) -> Result<u32> {
    let err = value.get("err").context("missing simulation result")?;
    if !err.is_null() {
        bail!("simulation failed: {err}; logs: {}", value["logs"]);
    }
    Ok(match value["unitsConsumed"].as_u64() {
        Some(units) => (units.saturating_mul(12) / 10).clamp(10_000, u64::from(max_cu)) as u32,
        None => max_cu,
    })
}

pub struct CrankerConfig {
    pub enabled: bool,
    pub enable_cleanup: bool,
    pub enable_close: bool,
    pub batch_size: usize,
    pub priority_fee_micro_lamports: u64,
    pub epoch_retention: u64,
    pub poll_interval_ms: Option<u64>,
    pub cleanup_min_interval_ms: Option<u64>,
    pub cleanup_batch_size: usize,
    pub max_cleanup_txs_per_cycle: usize,
    pub cleanup_failure_threshold: usize,
    pub to_returned_txs_per_cycle: usize,
    pub warn_balance_sol: f64,
    pub critical_balance_sol: f64,
    pub max_steps: usize,
    pub max_step_ms: u64,
    pub alt_scan_limit: usize,
    pub ids: CrankerProgramIds,
}

impl CrankerConfig {
    pub fn from_env() -> Result<Self> {
        Self::parse(
            |name| env::var(name).ok().filter(|s| !s.is_empty()),
            CrankerProgramIds::from_env()?,
        )
    }

    fn parse(get: impl Fn(&str) -> Option<String>, ids: CrankerProgramIds) -> Result<Self> {
        let flag = |k: &str, d: bool| get(k).map_or(d, |s| s == "true");
        let positive = |k: &str| -> Result<Option<u64>> {
            get(k)
                .map(|s| {
                    let n = s.parse::<u64>().with_context(|| format!("invalid {k}"))?;
                    ensure!((1..=9_007_199_254_740_991).contains(&n), "invalid {k}");
                    Ok(n)
                })
                .transpose()
        };
        let count =
            |k: &str, d: u64| -> Result<usize> { Ok(positive(k)?.unwrap_or(d).try_into()?) };
        let balance = |k: &str, d: f64| -> Result<f64> {
            let n = get(k)
                .map(|s| s.parse::<f64>())
                .transpose()
                .with_context(|| format!("invalid {k}"))?
                .unwrap_or(d);
            ensure!(n.is_finite() && n >= 0., "invalid {k}");
            Ok(n)
        };
        Ok(Self {
            enabled: flag("ENABLE_EPOCH_CRANKING", false),
            enable_cleanup: flag("ENABLE_CLEANUP", true),
            enable_close: flag("CRANK_CLOSE_EPOCHS", true),
            batch_size: count("CRANK_BATCH_SIZE", 15)?,
            priority_fee_micro_lamports: get("CRANK_PRIORITY_FEE_MICRO_LAMPORTS")
                .map(|s| s.parse::<u64>())
                .transpose()
                .context("invalid CRANK_PRIORITY_FEE_MICRO_LAMPORTS")?
                .unwrap_or(MIN_PRICE)
                .min(MAX_PRICE),
            epoch_retention: positive("CRANK_EPOCH_RETENTION")?.unwrap_or(7),
            poll_interval_ms: positive("CRANK_POLL_INTERVAL_MS")?,
            cleanup_min_interval_ms: positive("CLEANUP_MIN_INTERVAL_MS")?,
            cleanup_batch_size: count("CLEANUP_BATCH_SIZE", 15)?,
            max_cleanup_txs_per_cycle: count("MAX_CLEANUP_TXS_PER_CYCLE", 50)?,
            cleanup_failure_threshold: count("CLEANUP_FAILURE_THRESHOLD", 30)?,
            to_returned_txs_per_cycle: count("CLEANUP_TO_RETURNED_TXS_PER_CYCLE", 10)?,
            warn_balance_sol: balance("CRANK_WARN_BALANCE_SOL", 0.3)?,
            critical_balance_sol: balance("CRANK_CRITICAL_BALANCE_SOL", 0.1)?,
            max_steps: count("MAX_CRANK_STEPS_PER_CYCLE", 50)?,
            max_step_ms: positive("MAX_CRANK_STEP_MS")?.unwrap_or(45_000),
            alt_scan_limit: get("ALT_RECLAIM_SCAN_LIMIT")
                .map(|s| s.parse())
                .transpose()
                .context("invalid ALT_RECLAIM_SCAN_LIMIT")?
                .unwrap_or(200),
            ids,
        })
    }

    fn intervals(&self, seconds: Option<i64>) -> (Duration, Duration) {
        let ms = seconds
            .filter(|&n| n > 0)
            .map(|n| (n as u64).saturating_mul(1000));
        let poll = self.poll_interval_ms.unwrap_or_else(|| {
            ms.map_or(15000, |n| (n.saturating_add(120) / 240).clamp(10000, 60000))
        });
        let cleanup = self.cleanup_min_interval_ms.unwrap_or_else(|| {
            ms.map_or(300000, |n| {
                (n.saturating_add(24) / 48).clamp(300000, 1800000)
            })
        });
        (Duration::from_millis(poll), Duration::from_millis(cleanup))
    }
}

fn load_signer() -> Result<SigningKey> {
    let path = env::var_os("SOLANA_KEYPAIR_PATH").filter(|s| !s.is_empty());
    let key = match env::var("SOLANA_PRIVATE_KEY") {
        Ok(s) => Some(Zeroizing::new(s)).filter(|s| !s.trim().is_empty()),
        Err(env::VarError::NotPresent) => None,
        Err(_) => bail!("invalid SOLANA_PRIVATE_KEY"),
    };
    match (path, key) {
        (Some(p), None) => key_from_file(Path::new(&p), None),
        (None, Some(s)) => key_from_base58(&s, None),
        _ => bail!(
            "epoch cranking requires exactly one of SOLANA_KEYPAIR_PATH and SOLANA_PRIVATE_KEY"
        ),
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CrankerStatus {
    enabled: bool,
    last_tick_ms: Option<i64>,
    last_action: Option<&'static str>,
    last_error: Option<&'static str>,
}

#[derive(Debug)]
pub struct CrankStepResult {
    pub action: &'static str,
    pub progress_fingerprint: String,
    pub signature: Option<String>,
    pub detail: Option<String>,
}

impl CrankStepResult {
    fn new(action: &'static str, signature: Option<String>) -> Self {
        Self {
            action,
            progress_fingerprint: format!("{action}:/"),
            signature,
            detail: None,
        }
    }

    fn progress(mut self, index: usize, total: usize) -> Self {
        self.progress_fingerprint = format!("{}:{index}/{total}", self.action);
        self
    }

    fn idle(reason: &str) -> Self {
        Self {
            detail: Some(reason.into()),
            ..Self::new("idle", None)
        }
    }

    fn partial(&mut self, error: &anyhow::Error) {
        self.detail = Some(format!("{error:#}"));
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Category {
    AlreadyDone,
    NotReady,
    InvalidGateway,
    Real,
}

fn classify(text: &str) -> Category {
    let code = [
        ("Error Number:", 10),
        ("custom program error: 0x", 16),
        ("\"Custom\":", 10),
    ]
    .into_iter()
    .find_map(|(prefix, base)| {
        let tail = text.split_once(prefix)?.1.trim_start();
        let digits = tail.split(|c: char| !c.is_digit(base)).next()?;
        u32::from_str_radix(digits, base).ok()
    });
    let lower = text.to_ascii_lowercase();
    match code {
        Some(0 | 3007 | 3012 | 6039 | 6043 | 6047 | 6051) => Category::AlreadyDone,
        Some(6031 | 6034 | 6036 | 6040 | 6048 | 6050 | 6053 | 6079) => Category::NotReady,
        Some(6102) => {
            if text
                .rsplit_once("Program log: Instruction: ")
                .and_then(|(_, s)| {
                    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .next()
                })
                == Some("FinalizeGone")
            {
                Category::NotReady
            } else {
                Category::Real
            }
        }
        Some(6049) => Category::InvalidGateway,
        _ if lower.contains("invalidgatewayaccount")
            || lower.contains("invalid gateway account") =>
        {
            Category::InvalidGateway
        }
        _ if [
            "already in use",
            "already been processed",
            "alreadyprocessed",
        ]
        .iter()
        .any(|s| lower.contains(s)) =>
        {
            Category::AlreadyDone
        }
        _ if [
            "blockhashnotfound",
            "blockhash not found",
            "block height exceeded",
            "fetch failed",
            "connection terminated",
            "econnreset",
            "etimedout",
            "timed out",
            "429 too many requests",
            "http error (429)",
            "too many requests",
            "rate limit",
            "rate-limited",
        ]
        .iter()
        .any(|s| lower.contains(s)) =>
        {
            Category::NotReady
        }
        _ => Category::Real,
    }
}

struct Epoch {
    raw: Vec<u8>,
    account: EpochAccount,
    tally: usize,
    distribution: usize,
    tallied: bool,
    distributed: bool,
    submitted: u8,
    closed: u8,
    receipt: bool,
}

impl Epoch {
    fn decode(raw: Vec<u8>, index: u64, bump: u8) -> Result<Self> {
        let account = EpochAccount::decode(&raw)?;
        ensure!(
            account.epoch_index == index && account.bump == bump,
            "epoch index or bump mismatch"
        );
        Ok(Self {
            account,
            tally: u32::from_le_bytes(raw[120..124].try_into()?) as usize,
            distribution: u32::from_le_bytes(raw[116..120].try_into()?) as usize,
            tallied: raw[128] == 1,
            distributed: raw[127] == 1,
            submitted: raw[126],
            closed: raw[131],
            receipt: raw[9406] != 0,
            raw,
        })
    }
}

struct Confirmed {
    signature: String,
    slot: Option<u64>,
}

type Pair = (Pubkey, Pubkey);
#[derive(Default)]
struct CompoundSweep {
    epoch: Option<u64>,
    discoveries: u8,
    planned: usize,
    pending: VecDeque<Pair>,
    retry: VecDeque<Pair>,
    failed: BTreeSet<Pair>,
    exhausted: bool,
}

#[derive(Default)]
struct Maintenance {
    scans: BTreeMap<&'static str, Instant>,
    floor: u64,
    finalize_epoch: Option<u64>,
    finalize: VecDeque<(Pubkey, bool)>,
    compound: CompoundSweep,
    failed_claims: BTreeSet<Pair>,
}
pub struct EpochCranker {
    cfg: CrankerConfig,
    rpc: SolanaObserverClient,
    fee_cache: Mutex<Option<(Instant, u64)>>,
    signer: SigningKey,
    payer: Pubkey,
    status: Arc<Mutex<CrankerStatus>>,
    maintenance: Maintenance,
    cleanup_interval: Duration,
}

impl EpochCranker {
    pub(super) fn from_env(
        live: bool,
        rpc: SolanaObserverClient,
        status: Arc<Mutex<CrankerStatus>>,
    ) -> Result<Option<Self>> {
        let enabled = env::var("ENABLE_EPOCH_CRANKING").is_ok_and(|s| s == "true");
        Self::activate(live, enabled, || {
            let cfg = CrankerConfig::from_env()?;
            ensure!(cfg.enabled, "cranker disabled");
            Ok(Self::new(cfg, rpc, load_signer()?, status))
        })
    }

    fn activate(
        live: bool,
        enabled: bool,
        init: impl FnOnce() -> Result<Self>,
    ) -> Result<Option<Self>> {
        if enabled && !live {
            eprintln!("Dry-run: ignoring ENABLE_EPOCH_CRANKING=true");
        }
        (live && enabled).then(init).transpose()
    }

    fn new(
        cfg: CrankerConfig,
        mut rpc: SolanaObserverClient,
        signer: SigningKey,
        status: Arc<Mutex<CrankerStatus>>,
    ) -> Self {
        rpc.gar_program = cfg.ids.gar;
        rpc.arns_program = cfg.ids.arns;
        status.lock().enabled = true;
        Self {
            payer: address(&signer),
            rpc,
            fee_cache: Mutex::new(None),
            signer,
            status,
            maintenance: Maintenance::default(),
            cleanup_interval: cfg.intervals(None).1,
            cfg,
        }
    }

    fn error(&self, context: &'static str, e: &anyhow::Error) -> Category {
        let text = format!("{e:#}");
        let category = classify(&text);
        if matches!(category, Category::Real | Category::InvalidGateway) {
            self.status.lock().last_error = Some(context);
            eprintln!("cranker level=error context={context} error={text:?}");
        } else {
            eprintln!("cranker level=debug context={context} category={category:?}");
        }
        category
    }

    pub(super) async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|v| *v) => (),
            _ = self.poll() => (),
        }
    }

    async fn poll(&mut self) {
        let duration = match self.rpc.fetch_epoch_settings().await {
            Ok(s) => Some(s.epoch_duration),
            Err(e) => {
                eprintln!("cranker level=warn using fallback intervals: {e:#}");
                None
            }
        };
        let (poll, cleanup) = self.cfg.intervals(duration);
        self.cleanup_interval = cleanup;
        let mut timer = tokio::time::interval(poll);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick = 0;
        loop {
            timer.tick().await;
            sleep(Duration::from_millis(
                1000 + u64::from(OsRng.next_u32() % 4001),
            ))
            .await;
            self.status.lock().last_tick_ms = Some(now_ms());
            if tick == 0
                && (self.cfg.warn_balance_sol > 0. || self.cfg.critical_balance_sol > 0.)
                && let Ok(balance) = self.balance().await
            {
                let sol = balance as f64 / 1e9;
                if sol < self.cfg.critical_balance_sol {
                    eprintln!("cranker level=error balance_sol={sol}");
                } else if sol < self.cfg.warn_balance_sol {
                    eprintln!("cranker level=warn balance_sol={sol}");
                }
            }
            tick = (tick + 1) % 30;
            if let Err(e) = self.cycle().await {
                self.error("crank_epoch", &e);
            }
        }
    }

    fn due(&mut self, key: &'static str) -> bool {
        if self
            .maintenance
            .scans
            .get(key)
            .is_some_and(|t| t.elapsed() < self.cleanup_interval)
        {
            return false;
        }
        self.maintenance.scans.insert(key, Instant::now());
        true
    }

    async fn cycle(&mut self) -> Result<()> {
        // Stop between confirmed steps, rather than abandoning a partially extended ALT.
        let started = Instant::now();
        let limit = Duration::from_millis(self.cfg.max_step_ms);
        let mut last = None;
        for _ in 0..self.cfg.max_steps {
            if started.elapsed() >= limit {
                break;
            }
            let settings = self.rpc.fetch_epoch_settings().await?;
            if !settings.enabled || started.elapsed() >= limit {
                break;
            }
            let result = self.crank_epoch_step(&settings, now_ms() / 1000).await?;
            self.status.lock().last_action = Some(result.action);
            eprintln!(
                "cranker action={} next_epoch={} progress={} signature={:?} detail={:?}",
                result.action,
                settings.current_epoch_index,
                result.progress_fingerprint,
                result.signature,
                result.detail
            );
            if result.action == "idle" {
                if self.cfg.enable_cleanup && self.due("cleanup") {
                    self.run_cleanup(settings.current_epoch_index, now_ms() / 1000)
                        .await;
                }
                break;
            }
            if last.as_ref() == Some(&result.progress_fingerprint) {
                eprintln!("cranker stalled progress={}", result.progress_fingerprint);
                break;
            }
            last = Some(result.progress_fingerprint);
        }
        Ok(())
    }

    async fn balance(&self) -> Result<u64> {
        let r: Value = self
            .rpc
            .rpc(
                "getBalance",
                json!([self.payer.to_string(),{"commitment":"confirmed"}]),
            )
            .await?;
        r["value"].as_u64().context("missing payer balance")
    }

    async fn priority_fee(&self) -> u64 {
        if let Some((at, price)) = *self.fee_cache.lock()
            && at.elapsed() < Duration::from_secs(15)
        {
            return price;
        }
        let recent: Vec<Value> = self
            .rpc
            .rpc("getRecentPrioritizationFees", json!([]))
            .await
            .unwrap_or_default();
        let price = priority_fee_from_slots(&recent, self.cfg.priority_fee_micro_lamports);
        *self.fee_cache.lock() = Some((Instant::now(), price));
        price
    }

    async fn send(&self, ix: Instruction, cu: u32) -> Result<String> {
        Ok(self.send_batch(vec![ix], cu, &[]).await?.signature)
    }

    async fn send_batch(
        &self,
        instructions: Vec<Instruction>,
        max_cu: u32,
        tables: &[AddressTableLookupInput],
    ) -> Result<Confirmed> {
        self.send_batch_with_min_slot(instructions, max_cu, tables, None)
            .await
    }

    async fn send_batch_with_min_slot(
        &self,
        mut instructions: Vec<Instruction>,
        max_cu: u32,
        tables: &[AddressTableLookupInput],
        min_slot: Option<u64>,
    ) -> Result<Confirmed> {
        let value = self
            .simulate_batch(&mut instructions, max_cu, tables, min_slot)
            .await?;
        self.submit_simulated(instructions, max_cu, tables, &value, min_slot)
            .await
    }

    async fn simulate_batch(
        &self,
        instructions: &mut Vec<Instruction>,
        max_cu: u32,
        tables: &[AddressTableLookupInput],
        min_slot: Option<u64>,
    ) -> Result<Value> {
        let price = self.priority_fee().await;
        instructions.splice(
            ..0,
            [
                set_compute_unit_limit(max_cu),
                set_compute_unit_price(price),
            ],
        );
        // The RPC replaces this placeholder blockhash before simulation.
        let simulation = compile_and_sign_v0_tx(&self.signer, [0; 32], instructions, tables)?;
        let mut config =
            json!({"encoding":"base64","sigVerify":false,"replaceRecentBlockhash":true});
        if let Some(slot) = min_slot {
            config["minContextSlot"] = json!(slot);
        }
        let mut result: Value = self
            .rpc
            .rpc(
                "simulateTransaction",
                json!([STANDARD.encode(simulation), config]),
            )
            .await?;
        if let Some(slot) = min_slot {
            ensure!(
                result["context"]["slot"]
                    .as_u64()
                    .is_some_and(|s| s >= slot),
                "simulation behind SlotHashes context"
            );
        }
        result
            .get_mut("value")
            .context("missing simulation result")
            .map(Value::take)
    }

    async fn submit_simulated(
        &self,
        mut instructions: Vec<Instruction>,
        max_cu: u32,
        tables: &[AddressTableLookupInput],
        value: &Value,
        min_slot: Option<u64>,
    ) -> Result<Confirmed> {
        instructions[0] = set_compute_unit_limit(simulated_units(value, max_cu)?);
        let latest: Value = self
            .rpc
            .rpc("getLatestBlockhash", json!([{"commitment":"confirmed"}]))
            .await?;
        let hash: Pubkey = latest["value"]["blockhash"]
            .as_str()
            .context("missing blockhash")?
            .parse()?;
        let wire = compile_and_sign_v0_tx(&self.signer, hash.to_bytes(), &instructions, tables)?;
        let signature = bs58::encode(&wire[1..65]).into_string();
        let mut config =
            json!({"encoding":"base64","preflightCommitment":"confirmed","maxRetries":3});
        if let Some(slot) = min_slot {
            config["minContextSlot"] = json!(slot);
        }
        let returned: String = self
            .rpc
            .rpc("sendTransaction", json!([STANDARD.encode(wire), config]))
            .await?;
        ensure!(
            returned == signature,
            "RPC returned wrong transaction signature"
        );
        timeout(Duration::from_secs(45), async {
            loop {
                let response: Value = self
                    .rpc
                    .rpc("getSignatureStatuses", json!([[signature]]))
                    .await?;
                let status = &response["value"][0];
                ensure!(
                    status["err"].is_null(),
                    "transaction {signature} failed: {}",
                    status["err"]
                );
                if matches!(
                    status["confirmationStatus"].as_str(),
                    Some("confirmed" | "finalized")
                ) {
                    return Ok(Confirmed {
                        signature,
                        slot: status["slot"].as_u64(),
                    });
                }
                sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .context("transaction confirmation timed out")?
    }

    async fn account(&self, key: Pubkey, owner: Pubkey) -> Result<Option<Vec<u8>>> {
        let Some(info) = self.rpc.get_account_info(&key, "confirmed").await? else {
            return Ok(None);
        };
        ensure!(info.owner == owner, "unexpected owner for {key}");
        Ok(Some(info.data))
    }

    async fn scan<T>(
        &self,
        program: Pubkey,
        disc: [u8; 8],
        index: Option<u64>,
        decode: fn(&[u8]) -> Result<T>,
    ) -> Result<Vec<(Pubkey, T)>> {
        let mut filters =
            vec![json!({"memcmp":{"offset":0,"bytes":bs58::encode(disc).into_string()}})];
        if let Some(i) = index {
            filters.push(
                json!({"memcmp":{"offset":8,"bytes":bs58::encode(i.to_le_bytes()).into_string()}}),
            );
        }
        let rows: Vec<ProgramAccount> = self
            .rpc
            .rpc(
                "getProgramAccounts",
                json!([
                    program.to_string(),
                    {"commitment":"confirmed","encoding":"base64","filters":filters}
                ]),
            )
            .await?;
        rows.into_iter()
            .map(|r| {
                let info = r.account.decode()?;
                ensure!(info.owner == program, "program scan owner mismatch");
                Ok((r.pubkey.parse()?, decode(&info.data)?))
            })
            .collect()
    }

    async fn gar_settings(&self) -> Result<GarSettings> {
        let gar = self.cfg.ids.gar;
        GarSettings::decode(
            &self
                .account(gar_settings_pda(&gar)?.0, gar)
                .await?
                .context("missing GAR settings")?,
        )
    }

    async fn epoch(&self, index: u64, min_slot: Option<u64>) -> Result<Option<Epoch>> {
        let gar = self.cfg.ids.gar;
        let (key, bump) = epoch_pda(&gar, index)?;
        let raw = if let Some(slot) = min_slot {
            #[derive(Deserialize)]
            struct Reply {
                value: Option<EncodedAccount>,
            }
            let reply: Reply = self
                .rpc
                .rpc(
                    "getAccountInfo",
                    json!([
                        key.to_string(),
                        {"encoding":"base64","commitment":"confirmed","minContextSlot":slot}
                    ]),
                )
                .await?;
            let Some(account) = reply.value else {
                return Ok(None);
            };
            let info = account.decode()?;
            ensure!(info.owner == gar, "epoch owner mismatch");
            Some(info.data)
        } else {
            self.account(key, gar).await?
        };
        raw.map(|bytes| Epoch::decode(bytes, index, bump))
            .transpose()
    }

    async fn slot(&self, commitment: &str) -> Result<u64> {
        self.rpc
            .rpc("getSlot", json!([{"commitment":commitment}]))
            .await
    }

    async fn recent_lookup_slot(&self) -> Result<(u64, u64)> {
        #[derive(Deserialize)]
        struct ContextSlot {
            slot: u64,
        }
        #[derive(Deserialize)]
        struct Reply {
            context: ContextSlot,
            value: EncodedAccount,
        }
        let reply: Reply = self
            .rpc
            .rpc(
                "getAccountInfo",
                json!([SLOT_HASHES, {"encoding":"base64","commitment":"finalized"}]),
            )
            .await?;
        let info = reply.value.decode()?;
        ensure!(info.owner == SYSVAR_OWNER, "wrong SlotHashes owner");
        let context = reply.context.slot;
        Ok((newest_slot_hash(&info.data, context)?, context))
    }

    async fn create_table(&self, addresses: Vec<Pubkey>) -> Result<(AddressTableLookupInput, u64)> {
        let mut retried = false;
        let table_key = loop {
            let (slot, context) = self.recent_lookup_slot().await?;
            let ix = ix_create_lookup_table(self.payer, slot)?;
            let table_key = ix.accounts[0].pubkey;
            let mut instructions = vec![ix];
            let value = self
                .simulate_batch(&mut instructions, 60000, &[], Some(context))
                .await?;
            if !retried && stale_lookup_slot(&value, slot) {
                retried = true;
                continue;
            }
            self.submit_simulated(instructions, 60000, &[], &value, None)
                .await?;
            break table_key;
        };
        for batch in addresses.chunks(20) {
            self.send(ix_extend_lookup_table(self.payer, table_key, batch)?, 60000)
                .await?;
        }
        let min_slot = timeout(Duration::from_secs(45), async {
            loop {
                if let Some((info, context_slot)) = self
                    .rpc
                    .get_account_info_with_slot(&table_key, "finalized")
                    .await?
                {
                    ensure!(info.owner == ALT_PROGRAM_ID, "wrong lookup table owner");
                    let table = AddressLookupTable::decode(&info.data)?;
                    ensure!(
                        table.authority == Some(self.payer) && table.deactivation_slot == u64::MAX,
                        "inactive lookup table"
                    );
                    if table.addresses == addresses && context_slot > table.last_extended_slot {
                        return Ok::<_, anyhow::Error>(table.last_extended_slot + 1);
                    }
                }
                sleep(Duration::from_millis(800)).await;
            }
        })
        .await
        .context("lookup table activation timed out")??;
        Ok((
            AddressTableLookupInput {
                table_key,
                addresses,
            },
            min_slot,
        ))
    }

    async fn prescribe(&self, epoch: &Epoch, count: u8) -> Result<String> {
        let ids = &self.cfg.ids;
        let registry = self
            .account(gateway_registry_pda(&ids.gar)?.0, ids.gar)
            .await?
            .context("missing gateway registry")?;
        let mut remaining = predicted_gateway_pdas(&ids.gar, &epoch.raw, &registry, count)?;
        let names = name_registry_pda(&ids.arns)?.0;
        let ix = ix_prescribe_epoch(
            ids,
            self.payer,
            epoch.account.epoch_index,
            &remaining,
            Some(names),
        )?;
        remaining.push(names);
        if remaining.len() > 24 {
            let (table, min_slot) = self.create_table(remaining).await?;
            return Ok(self
                .send_batch_with_min_slot(vec![ix], LIFECYCLE_CU, &[table], Some(min_slot))
                .await?
                .signature);
        }
        self.send(ix, LIFECYCLE_CU).await
    }

    async fn prescribe_with_prediction(&self, epoch: &Epoch, count: u8) -> Result<String> {
        match self.prescribe(epoch, count).await {
            Err(e) if classify(&format!("{e:#}")) == Category::InvalidGateway => {
                let fresh = self
                    .epoch(epoch.account.epoch_index, None)
                    .await?
                    .context("epoch disappeared")?;
                let settings = self.rpc.fetch_epoch_settings().await?;
                self.prescribe(&fresh, settings.prescribed_observer_count)
                    .await
            }
            result => result,
        }
    }

    async fn advance(&self, epoch: &Epoch, tally: bool) -> Result<CrankStepResult> {
        let index = epoch.account.epoch_index;
        let total = epoch.account.active_gateway_count as usize;
        let ids = &self.cfg.ids;
        let (action, start) = if tally {
            ("tally", epoch.tally)
        } else {
            ("distribute", epoch.distribution)
        };
        let mut keys = Vec::new();
        if total > 0 {
            let slots = self.rpc.fetch_gateway_registry().await?;
            for i in start..total.min(start + self.cfg.batch_size.min(18)) {
                let op = slots.get(i).map(|s| s.operator).unwrap_or_default();
                keys.push(if op == Pubkey::default() {
                    ids.gar
                } else {
                    gateway_pda(&ids.gar, &op)?.0
                });
            }
        }
        let ix = if tally {
            ix_tally_weights(ids, self.payer, index, &keys)?
        } else {
            ix_distribute_epoch(ids, self.payer, index, &self.gar_settings().await?, &keys)?
        };
        let tx = self.send_batch(vec![ix], LIFECYCLE_CU, &[]).await?;
        if total > 0 {
            for attempt in 0..3 {
                if attempt > 0 {
                    sleep(Duration::from_millis(300)).await;
                }
                match self.epoch(index, tx.slot).await {
                    Ok(Some(e))
                        if (if tally {
                            e.tallied || e.tally > start
                        } else {
                            e.distributed || e.distribution > start
                        }) =>
                    {
                        break;
                    }
                    Err(e) if attempt == 2 => {
                        return Err(e.context("cursor freshness check failed"));
                    }
                    _ if attempt == 2 => bail!(
                        "{action} of epoch {index} did not advance: cursor still {start}/{total} tx={}",
                        tx.signature
                    ),
                    _ => (),
                }
            }
        }
        Ok(CrankStepResult::new(action, Some(tx.signature)).progress(start, total))
    }

    async fn observers(&self, index: u64, live: bool) -> Result<Vec<Pubkey>> {
        let gar = self.cfg.ids.gar;
        let rows = self
            .scan(gar, OBSERVATION, Some(index), ObservationAccount::decode)
            .await?;
        let mut keys = Vec::new();
        let mut observers = Vec::new();
        for (key, o) in rows {
            ensure!(
                o.epoch_index == index
                    && observation_pda(&gar, index, &o.observer)? == (key, o.bump),
                "invalid observation PDA"
            );
            keys.push(key);
            observers.push(o.observer);
        }
        if !live {
            return Ok(observers);
        }
        let accounts = self.rpc.get_multiple_accounts(&keys, "confirmed").await?;
        Ok(observers
            .into_iter()
            .zip(accounts)
            .filter_map(|(observer, a)| {
                let a = a?;
                let o = ObservationAccount::decode(&a.data).ok()?;
                (a.owner == gar && o.epoch_index == index && o.observer == observer)
                    .then_some(observer)
            })
            .collect())
    }

    async fn close_old(&self, index: u64) -> Result<Option<CrankStepResult>> {
        let ids = &self.cfg.ids;
        let Some(old) = self.epoch(index, None).await? else {
            return Ok(None);
        };
        if !old.distributed {
            return Ok(None);
        }
        if old.submitted > old.closed {
            let observers = self.observers(index, true).await?;
            if observers.is_empty() {
                return Ok(None);
            }
            let batch = observers
                .iter()
                .take(8)
                .map(|&o| ix_close_observation(ids, self.payer, index, o))
                .collect::<Result<Vec<_>>>()?;
            let len = batch.len();
            let tx = self.send_batch(batch, DEFAULT_CU, &[]).await?;
            return Ok(Some(
                CrankStepResult::new("close_observation", Some(tx.signature))
                    .progress(len, observers.len()),
            ));
        }
        let creator = if old.receipt {
            let bytes = self
                .account(epoch_rent_receipt_pda(&ids.gar, index)?.0, ids.gar)
                .await?
                .context("missing epoch rent receipt")?;
            Some(EpochRentReceipt::decode(&bytes)?.creator)
        } else {
            None
        };
        let sig = self
            .send(
                ix_close_epoch(ids, self.payer, index, old.receipt, creator)?,
                DEFAULT_CU,
            )
            .await?;
        Ok(Some(CrankStepResult::new("close", Some(sig))))
    }

    async fn create(&self, index: u64) -> Result<CrankStepResult> {
        let settings = self.gar_settings().await?;
        let sig = self
            .send(
                ix_create_epoch(
                    &self.cfg.ids,
                    self.payer,
                    index,
                    settings.protocol_token_account,
                )?,
                LIFECYCLE_CU,
            )
            .await?;
        Ok(CrankStepResult::new("create", Some(sig)))
    }

    async fn crank_epoch_step(&mut self, s: &EpochSettings, now: i64) -> Result<CrankStepResult> {
        if !s.enabled {
            return Ok(CrankStepResult::idle("epochs_disabled"));
        }
        let current = s.current_epoch_index;
        let target = current.saturating_sub(1);
        let due = i128::from(now)
            >= i128::from(s.genesis_timestamp) + i128::from(current) * i128::from(s.epoch_duration);
        let Some(epoch) = self.epoch(target, None).await? else {
            if due {
                return self.create(current).await;
            }
            return Ok(CrankStepResult::idle(if current == 0 {
                "waiting_for_genesis"
            } else {
                "waiting_for_epoch"
            }));
        };
        if !epoch.tallied {
            return self.advance(&epoch, true).await;
        }
        if !epoch.account.prescriptions_done {
            return Ok(CrankStepResult::new(
                "prescribe",
                Some(
                    self.prescribe_with_prediction(&epoch, s.prescribed_observer_count)
                        .await?,
                ),
            ));
        }
        if now < epoch.account.end_timestamp {
            if self.cfg.enable_cleanup {
                if let Some(result) = self.names(now).await? {
                    return Ok(result);
                }
                if let Some(result) = self.claim_delegates().await? {
                    return Ok(result);
                }
            }
            return Ok(CrankStepResult::idle("waiting_for_observations"));
        }
        if !epoch.distributed {
            return self.advance(&epoch, false).await;
        }
        if self.cfg.enable_cleanup
            && let Some(result) = self.finalize_gone(s, now).await
        {
            return Ok(result);
        }
        if self.cfg.enable_close
            && let Some(old) = target.checked_sub(self.cfg.epoch_retention)
        {
            match self.close_old(old).await {
                Ok(Some(result)) => return Ok(result),
                Err(e) => {
                    self.error("close_epoch", &e);
                }
                _ => (),
            }
        }
        if let Some(result) = self.compound(current).await? {
            return Ok(result);
        }
        let ids = &self.cfg.ids;
        if let Some(bytes) = self
            .account(demand_factor_pda(&ids.arns)?.0, ids.arns)
            .await?
        {
            let df = DemandFactor::decode(&bytes)?;
            let period =
                now.saturating_sub(df.period_zero_start_timestamp).max(0) as u64 / 86400 + 1;
            if period > df.current_period {
                let sig = self
                    .send(ix_update_demand_factor(ids, self.payer)?, DEFAULT_CU)
                    .await?;
                return Ok(CrankStepResult::new("update_demand_factor", Some(sig)));
            }
        }
        if self.cfg.enable_cleanup
            && let Some(result) = self.names(now).await?
        {
            return Ok(result);
        }
        if due {
            return self.create(current).await;
        }
        Ok(CrankStepResult::idle("epoch_complete"))
    }

    async fn gateways(&self) -> Result<BTreeMap<Pubkey, Gateway>> {
        let gar = self.cfg.ids.gar;
        let rows = self
            .scan(gar, Gateway::DISCRIMINATOR, None, Gateway::decode)
            .await?;
        rows.into_iter()
            .map(|(key, g)| {
                ensure!(
                    gateway_pda(&gar, &g.operator)?.0 == key,
                    "gateway PDA mismatch"
                );
                Ok((g.operator, g))
            })
            .collect()
    }

    async fn delegations(&self) -> Result<Vec<Delegation>> {
        let gar = self.cfg.ids.gar;
        let rows = self
            .scan(gar, Delegation::DISCRIMINATOR, None, Delegation::decode)
            .await?;
        rows.into_iter()
            .map(|(key, d)| {
                ensure!(
                    delegation_pda(&gar, &d.gateway, &d.delegator)?.0 == key,
                    "delegation PDA mismatch"
                );
                Ok(d)
            })
            .collect()
    }

    async fn next_id(&self, owner: Pubkey) -> Result<u64> {
        let gar = self.cfg.ids.gar;
        let Some(data) = self
            .account(withdrawal_counter_pda(&gar, &owner)?.0, gar)
            .await?
        else {
            return Ok(0);
        };
        let counter = WithdrawalCounter::decode(&data)?;
        ensure!(counter.owner == owner, "withdrawal counter owner mismatch");
        Ok(counter.next_id)
    }

    async fn claim_delegates(&mut self) -> Result<Option<CrankStepResult>> {
        if !self.due("claim_delegate") {
            return Ok(None);
        }
        let gateways = self.gateways().await?;
        let mut due = Vec::new();
        for d in self.delegations().await? {
            if d.amount > 0
                && let Some(g) = gateways.get(&d.gateway)
                && (g.status == 1 || (g.status == 0 && !g.allow_delegated_staking))
            {
                due.push(((d.gateway, d.delegator), g.status == 1));
            }
        }
        let live: BTreeSet<_> = due.iter().map(|&(pair, _)| pair).collect();
        self.maintenance.failed_claims.retain(|p| live.contains(p));
        if due.is_empty() {
            return Ok(None);
        }
        due.sort_by_key(|(pair, _)| self.maintenance.failed_claims.contains(pair));
        let mut result = CrankStepResult::new("claim_delegate", None);
        let mut claimed = 0;
        for &(pair @ (operator, delegator), leaving) in due.iter().take(10) {
            match self.balance().await {
                Ok(n) if n >= 500_000_000 => (),
                Ok(_) => {
                    result.detail = Some("payer below delegate sweep floor".into());
                    break;
                }
                Err(e) => {
                    result.partial(&e);
                    break;
                }
            }
            let send = async {
                let next = self.next_id(delegator).await?;
                let build = if leaving {
                    ix_claim_delegate_from_leaving_gateway
                } else {
                    ix_claim_delegate_from_disabled_gateway
                };
                self.send(
                    build(&self.cfg.ids, self.payer, operator, delegator, next)?,
                    LIFECYCLE_CU,
                )
                .await
            }
            .await;
            match send {
                Ok(sig) => {
                    self.maintenance.failed_claims.remove(&pair);
                    claimed += 1;
                    result.signature = Some(sig);
                }
                Err(e) => {
                    self.maintenance.failed_claims.insert(pair);
                    result.partial(&e);
                }
            }
        }
        Ok(Some(result.progress(claimed, due.len())))
    }

    async fn finalize_one(&self, operator: Pubkey, current: u64) -> Result<String> {
        let ids = &self.cfg.ids;
        let data = self
            .account(gateway_pda(&ids.gar, &operator)?.0, ids.gar)
            .await?
            .context("missing leaving gateway")?;
        let gateway = Gateway::decode(&data)?;
        let slots = self.rpc.fetch_gateway_registry().await?;
        ensure!(
            gateway.operator == operator
                && slots
                    .get(gateway.registry_index as usize)
                    .is_some_and(|s| s.operator == operator),
            "stale gateway slot"
        );
        let swap = slots
            .last()
            .map(|s| s.operator)
            .filter(|&op| op != operator);
        self.send(
            ix_finalize_gone(ids, self.payer, operator, swap, current)?,
            DEFAULT_CU,
        )
        .await
    }

    async fn finalize_gone(&mut self, s: &EpochSettings, now: i64) -> Option<CrankStepResult> {
        let target = s.current_epoch_index.saturating_sub(1);
        if self.maintenance.finalize_epoch != Some(target) {
            self.maintenance.finalize_epoch = Some(target);
            self.maintenance.finalize.clear();
            match self.gateways().await {
                Ok(gateways) => {
                    self.maintenance.finalize = gateways
                        .into_values()
                        .filter(|g| {
                            g.status == 1
                                && g.total_delegated_stake == 0
                                && g.leave_timestamp.is_some_and(|t| {
                                    i128::from(t)
                                        + 7_776_000
                                        + 7 * i128::from(
                                            g.leave_epoch_duration.max(s.epoch_duration),
                                        )
                                        <= i128::from(now)
                                })
                        })
                        .take(30)
                        .map(|g| (g.operator, false))
                        .collect();
                }
                Err(e) => {
                    self.error("finalize_discovery", &e);
                }
            }
        }
        let count = self.maintenance.finalize.len().min(10);
        if count == 0 {
            return None;
        }
        let mut result = CrankStepResult::new("finalize_gone", None);
        let mut finalized = 0;
        for _ in 0..count {
            let (op, retry) = self.maintenance.finalize.pop_front()?;
            match self.finalize_one(op, s.current_epoch_index).await {
                Ok(sig) => {
                    result.signature = Some(sig);
                    finalized += 1;
                }
                Err(e) => {
                    if !retry {
                        self.maintenance.finalize.push_back((op, true));
                    }
                    result.partial(&e);
                }
            }
        }
        Some(result.progress(finalized, finalized + self.maintenance.finalize.len()))
    }

    fn compoundable(g: &Gateway, d: &Delegation) -> bool {
        // Positive pending reward iff stake * delta >= 1e18 and live stake can still increase.
        g.status == 0
            && d.amount < u64::MAX
            && u128::from(d.amount)
                .saturating_mul(g.cumulative_reward_per_token.saturating_sub(d.reward_debt))
                >= 1_000_000_000_000_000_000
    }

    async fn live_compounds(&self, pairs: &[Pair]) -> Result<Vec<Pair>> {
        let gar = self.cfg.ids.gar;
        let mut keys = Vec::new();
        for (op, delegator) in pairs {
            keys.push(gateway_pda(&gar, op)?.0);
            keys.push(delegation_pda(&gar, op, delegator)?.0);
        }
        let accounts = self.rpc.get_multiple_accounts(&keys, "confirmed").await?;
        Ok(pairs
            .iter()
            .zip(accounts.chunks_exact(2))
            .filter_map(|(&pair, a)| {
                let ga = a[0].as_ref()?;
                let da = a[1].as_ref()?;
                if ga.owner != gar || da.owner != gar {
                    return None;
                }
                let g = Gateway::decode(&ga.data).ok()?;
                let d = Delegation::decode(&da.data).ok()?;
                (g.operator == pair.0
                    && (d.gateway, d.delegator) == pair
                    && Self::compoundable(&g, &d))
                .then_some(pair)
            })
            .collect())
    }

    async fn compound(&mut self, current: u64) -> Result<Option<CrankStepResult>> {
        if self.maintenance.compound.epoch != Some(current) {
            self.maintenance.compound = CompoundSweep {
                epoch: Some(current),
                ..Default::default()
            };
        }
        let mut refilled = false;
        loop {
            let sweep = &mut self.maintenance.compound;
            if sweep.exhausted {
                return Ok(None);
            }
            if sweep.pending.is_empty() && sweep.retry.is_empty() {
                if refilled || sweep.discoveries >= 3 {
                    sweep.exhausted = true;
                    return Ok(None);
                }
                let gateways = self.gateways().await?;
                let rows = self.delegations().await?;
                let sweep = &mut self.maintenance.compound;
                for d in rows {
                    let pair = (d.gateway, d.delegator);
                    if !sweep.failed.contains(&pair)
                        && gateways
                            .get(&d.gateway)
                            .is_some_and(|g| Self::compoundable(g, &d))
                    {
                        sweep.pending.push_back(pair);
                    }
                }
                sweep.planned = sweep.pending.len();
                sweep.discoveries += 1;
                refilled = true;
                continue;
            }
            let mut result = CrankStepResult::new("compound", None).progress(
                sweep.planned - sweep.pending.len() - sweep.retry.len(),
                sweep.planned,
            );
            let candidates = if sweep.pending.is_empty() {
                sweep.retry.drain(..1).collect::<Vec<_>>()
            } else {
                sweep.pending.drain(..sweep.pending.len().min(6)).collect()
            };
            let live = match self.live_compounds(&candidates).await {
                Ok(v) => v,
                Err(e) => {
                    result.partial(&e);
                    return Ok(Some(result));
                }
            };
            if live.is_empty() {
                continue;
            }
            let batch = live
                .iter()
                .map(|&(op, d)| ix_compound_delegation_rewards(&self.cfg.ids, op, d))
                .collect::<Result<Vec<_>>>()?;
            match self.send_batch(batch, 1_400_000, &[]).await {
                Ok(tx) => result.signature = Some(tx.signature),
                Err(e) => {
                    let sweep = &mut self.maintenance.compound;
                    if live.len() > 1 {
                        sweep.planned += live.len();
                        sweep.retry.extend(live);
                    } else {
                        sweep.failed.insert(live[0]);
                    }
                    result.partial(&e);
                }
            }
            return Ok(Some(result));
        }
    }

    async fn arns_config(&self) -> Result<Option<ArnsConfig>> {
        let arns = self.cfg.ids.arns;
        self.account(arns_config_pda(&arns)?.0, arns)
            .await?
            .map(|raw| ArnsConfig::decode(&raw))
            .transpose()
    }

    async fn records(
        &self,
        cfg: &ArnsConfig,
        now: i64,
        expired: bool,
    ) -> Result<Vec<(Pubkey, ArnsRecord)>> {
        let arns = self.cfg.ids.arns;
        let rows = self
            .scan(arns, ArnsRecord::DISCRIMINATOR, None, ArnsRecord::decode)
            .await?;
        let mut due = Vec::new();
        for (key, record) in rows {
            if let Some(end) = record.end_timestamp {
                let grace = end.saturating_add(cfg.grace_period_seconds);
                let auction = grace.saturating_add(cfg.return_auction_duration_seconds);
                if now >= grace && (now >= auction) == expired {
                    ensure!(
                        arns_record_pda(&arns, &hash_name(&record.name))?.0 == key,
                        "ArNS record PDA mismatch"
                    );
                    due.push((key, record));
                }
            }
        }
        Ok(due)
    }

    async fn to_returned(&self, key: Pubkey, name: &str) -> Result<String> {
        let ids = &self.cfg.ids;
        let raw = self
            .account(key, ids.arns)
            .await?
            .context("record disappeared")?;
        let mut batch = Vec::new();
        if raw.get(8..40) != Some(hash_name(name).as_slice()) {
            batch.push(ix_migrate_arns_record(ids, self.payer, name)?);
        }
        batch.push(ix_prune_name_to_returned(ids, self.payer, name)?);
        Ok(self.send_batch(batch, DEFAULT_CU, &[]).await?.signature)
    }

    async fn names(&mut self, now: i64) -> Result<Option<CrankStepResult>> {
        let ids = self.cfg.ids;
        let mut config = None;
        for action in [
            "prune_name_to_returned",
            "prune_returned_names",
            "prune_expired_names",
        ] {
            if !self.due(action) {
                continue;
            }
            if config.is_none() {
                config = self.arns_config().await?;
            }
            let Some(cfg) = config.as_ref() else {
                continue;
            };
            if action == "prune_name_to_returned" {
                let rows = self.records(cfg, now, false).await?;
                if rows.is_empty() {
                    continue;
                }
                let mut result = CrankStepResult::new(action, None);
                let mut count = 0;
                for (key, record) in rows.iter().take(self.cfg.to_returned_txs_per_cycle) {
                    match self.to_returned(*key, &record.name).await {
                        Ok(sig) => {
                            count += 1;
                            result.signature = Some(sig);
                        }
                        Err(e) if count == 0 => return Err(e),
                        Err(e) => {
                            result.partial(&e);
                            break;
                        }
                    }
                }
                return Ok(Some(result.progress(count, rows.len())));
            }
            let returned = action == "prune_returned_names";
            let mut keys = Vec::new();
            if returned {
                for (key, r) in self
                    .scan(
                        ids.arns,
                        ReturnedName::DISCRIMINATOR,
                        None,
                        ReturnedName::decode,
                    )
                    .await?
                {
                    if r.returned_at
                        .saturating_add(cfg.return_auction_duration_seconds)
                        <= now
                    {
                        ensure!(
                            returned_name_pda(&ids.arns, &hash_name(&r.name))?.0 == key,
                            "returned name PDA mismatch"
                        );
                        keys.push(key);
                    }
                }
            } else {
                keys.extend(
                    self.records(cfg, now, true)
                        .await?
                        .into_iter()
                        .map(|(key, _)| key),
                );
            }
            if keys.is_empty() {
                continue;
            }
            let total = keys.len();
            keys.truncate(self.cfg.cleanup_batch_size.min(26));
            let build = if returned {
                ix_prune_returned_names
            } else {
                ix_prune_expired_names
            };
            let sig = self
                .send(
                    build(&ids, self.payer, keys.len() as u8, &keys)?,
                    LIFECYCLE_CU,
                )
                .await?;
            return Ok(Some(
                CrankStepResult::new(action, Some(sig)).progress(keys.len(), total),
            ));
        }
        Ok(None)
    }

    async fn run_cleanup(&mut self, current: u64, now: i64) -> usize {
        if !self.cfg.enable_cleanup {
            return 0;
        }
        let max = self.cfg.max_cleanup_txs_per_cycle;
        let mut budget = max;
        // Phase 2 (returned names) belongs to the epoch step; dust scans fail independently.
        for phase in [
            "expired_names",
            "deficient_gateways",
            "observations",
            "delegations",
            "withdrawals",
            "requests",
            "lookup_tables",
        ] {
            if budget == 0 {
                break;
            }
            let result = match phase {
                "expired_names" => self.cleanup_expired(now, &mut budget).await,
                "deficient_gateways" => self.cleanup_gateways(&mut budget).await,
                "observations" => self.cleanup_observations(current, &mut budget).await,
                "delegations" => self.cleanup_delegations(&mut budget).await,
                "withdrawals" => self.cleanup_withdrawals(&mut budget).await,
                "requests" => self.cleanup_requests(now, &mut budget).await,
                _ => self.cleanup_tables(&mut budget).await,
            };
            if let Err(e) = result {
                self.error(phase, &e);
            }
        }
        eprintln!("cranker cleanup_txs={}", max - budget);
        max - budget
    }

    async fn cleanup_send(&self, ix: Instruction, units: u32, budget: &mut usize) -> Result<()> {
        ensure!(*budget > 0, "cleanup budget exhausted");
        let sig = self.send(ix, units).await?;
        *budget -= 1;
        eprintln!("cranker cleanup_signature={sig}");
        Ok(())
    }

    async fn cleanup_expired(&self, now: i64, budget: &mut usize) -> Result<()> {
        let Some(cfg) = self.arns_config().await? else {
            return Ok(());
        };
        if cfg.next_records_prune_timestamp > now {
            return Ok(());
        }
        let keys: Vec<_> = self
            .records(&cfg, now, true)
            .await?
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        for batch in keys
            .chunks(self.cfg.cleanup_batch_size.min(26))
            .take(*budget)
        {
            let ix = ix_prune_expired_names(&self.cfg.ids, self.payer, batch.len() as u8, batch)?;
            self.cleanup_send(ix, LIFECYCLE_CU, budget).await?;
        }
        Ok(())
    }

    async fn cleanup_gateways(&self, budget: &mut usize) -> Result<()> {
        for g in self.gateways().await?.into_values() {
            if *budget == 0 {
                break;
            }
            if g.status != 0
                || usize::from(g.failed_consecutive) < self.cfg.cleanup_failure_threshold
            {
                continue;
            }
            let result = async {
                let id = self.next_id(g.operator).await?;
                let ix = ix_prune_gateway(
                    &self.cfg.ids,
                    self.payer,
                    g.operator,
                    id,
                    &self.gar_settings().await?,
                )?;
                self.cleanup_send(ix, LIFECYCLE_CU, budget).await
            }
            .await;
            if let Err(e) = result {
                self.error("prune_gateway", &e);
            }
        }
        Ok(())
    }

    async fn cleanup_observations(&mut self, current: u64, budget: &mut usize) -> Result<()> {
        let Some(index) = current.checked_sub(self.cfg.epoch_retention + 1) else {
            return Ok(());
        };
        if index < self.maintenance.floor {
            return Ok(());
        }
        if self.epoch(index, None).await?.is_none() {
            self.maintenance.floor = index + 1;
            return Ok(());
        }
        self.maintenance.floor = index;
        for o in self.observers(index, false).await? {
            if *budget == 0 {
                break;
            }
            let ix = ix_close_observation(&self.cfg.ids, self.payer, index, o)?;
            if let Err(e) = self.cleanup_send(ix, DEFAULT_CU, budget).await
                && matches!(
                    self.error("close_observation", &e),
                    Category::Real | Category::InvalidGateway
                )
            {
                break;
            }
        }
        Ok(())
    }

    async fn cleanup_delegations(&self, budget: &mut usize) -> Result<()> {
        for d in self.delegations().await? {
            if *budget == 0 {
                break;
            }
            if d.amount != 0 {
                continue;
            }
            let ix = ix_close_empty_delegation(&self.cfg.ids, self.payer, d.gateway, d.delegator)?;
            if let Err(e) = self.cleanup_send(ix, DEFAULT_CU, budget).await {
                self.error("close_empty_delegation", &e);
            }
        }
        Ok(())
    }

    async fn cleanup_withdrawals(&self, budget: &mut usize) -> Result<()> {
        let ids = &self.cfg.ids;
        for (key, w) in self
            .scan(ids.gar, Withdrawal::DISCRIMINATOR, None, Withdrawal::decode)
            .await?
        {
            if *budget == 0 {
                break;
            }
            if w.amount != 0 {
                continue;
            }
            ensure!(
                withdrawal_pda(&ids.gar, &w.owner, w.withdrawal_id)?.0 == key,
                "withdrawal PDA mismatch"
            );
            let ix = ix_close_drained_withdrawal(ids, self.payer, w.owner, w.withdrawal_id)?;
            if let Err(e) = self.cleanup_send(ix, DEFAULT_CU, budget).await {
                self.error("close_drained_withdrawal", &e);
            }
        }
        Ok(())
    }

    async fn cleanup_requests(&self, now: i64, budget: &mut usize) -> Result<()> {
        let ids = &self.cfg.ids;
        for (key, r) in self
            .scan(
                ids.core,
                PrimaryNameRequest::DISCRIMINATOR,
                None,
                PrimaryNameRequest::decode,
            )
            .await?
        {
            if *budget == 0 {
                break;
            }
            if r.expires_at > now {
                continue;
            }
            ensure!(
                primary_name_request_pda(&ids.core, &r.initiator)?.0 == key,
                "request PDA mismatch"
            );
            let ix = ix_close_expired_request(ids, self.payer, r.initiator)?;
            if let Err(e) = self.cleanup_send(ix, DEFAULT_CU, budget).await {
                self.error("close_expired_request", &e);
            }
        }
        Ok(())
    }

    async fn cleanup_tables(&self, budget: &mut usize) -> Result<()> {
        let limit = self.cfg.alt_scan_limit.min(1000);
        if limit == 0 {
            return Ok(());
        }
        let sigs: Vec<Value> = self
            .rpc
            .rpc(
                "getSignaturesForAddress",
                json!([self.payer.to_string(),{"limit":limit,"commitment":"confirmed"}]),
            )
            .await?;
        let mut tables = BTreeSet::new();
        for row in sigs.iter().take(limit) {
            if tables.len() >= budget.saturating_mul(3) {
                break;
            }
            let Some(sig) = row["signature"].as_str() else {
                continue;
            };
            let Ok(tx) = self.rpc.rpc::<Value>("getTransaction", json!([
                sig,
                {"encoding":"json","maxSupportedTransactionVersion":1,"commitment":"confirmed"}
            ])).await else {
                continue;
            };
            if let Some(lookups) = tx["transaction"]["message"]["addressTableLookups"].as_array() {
                for entry in lookups {
                    if let Some(key) = entry["accountKey"]
                        .as_str()
                        .and_then(|key| key.parse::<Pubkey>().ok())
                    {
                        tables.insert(key);
                    }
                }
            }
        }
        if tables.is_empty() {
            return Ok(());
        }
        let slot = self.slot("confirmed").await?;
        for key in tables {
            if *budget == 0 {
                break;
            }
            if let Err(e) = self.reclaim(key, slot, budget).await {
                self.error("reclaim_lookup_table", &e);
            }
        }
        Ok(())
    }

    async fn reclaim(&self, key: Pubkey, slot: u64, budget: &mut usize) -> Result<()> {
        let Some(raw) = self.account(key, ALT_PROGRAM_ID).await? else {
            return Ok(());
        };
        let table = AddressLookupTable::decode(&raw)?;
        if table.authority != Some(self.payer) || table.addresses.is_empty() {
            return Ok(());
        }
        let ix = if table.deactivation_slot == u64::MAX {
            ix_deactivate_lookup_table(self.payer, key)
        } else if slot > table.deactivation_slot.saturating_add(513) {
            ix_close_lookup_table(self.payer, key)
        } else {
            return Ok(());
        };
        let ids = &self.cfg.ids;
        for batch in table.addresses.chunks(100) {
            let keys = batch.iter().map(ToString::to_string).collect::<Vec<_>>();
            let reply: Value = self.rpc.rpc("getMultipleAccounts", json!([
                keys,
                {"encoding":"base64","commitment":"confirmed","dataSlice":{"offset":0,"length":0}}
            ])).await?;
            let rows = reply["value"]
                .as_array()
                .context("invalid lookup owner response")?;
            if rows.len() != batch.len()
                || !rows.iter().all(|row| {
                    row["owner"]
                        .as_str()
                        .and_then(|s| s.parse::<Pubkey>().ok())
                        .is_some_and(|owner| owner == ids.gar || owner == ids.arns)
                })
            {
                return Ok(());
            }
        }
        self.cleanup_send(ix, 30000, budget).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::solana::epoch_settings_pda;
    use super::*;
    use axum::{Json, Router, extract::State, routing::post};
    fn config() -> CrankerConfig {
        CrankerConfig::parse(|_| None, CrankerProgramIds::default()).unwrap()
    }

    #[test]
    fn priority_fee_config() -> Result<()> {
        assert_eq!(config().priority_fee_micro_lamports, 100);
        for price in [0, 1234] {
            let cfg = CrankerConfig::parse(
                |k| (k == "CRANK_PRIORITY_FEE_MICRO_LAMPORTS").then(|| price.to_string()),
                CrankerProgramIds::default(),
            )?;
            assert_eq!(cfg.priority_fee_micro_lamports, price);
        }
        Ok(())
    }

    #[test]
    fn simulation_budget() -> Result<()> {
        for (used, expected) in [(97_296, 116_755), (6_025, 10_000), (390_000, DEFAULT_CU)] {
            let value = json!({"err":null,"unitsConsumed":used});
            assert_eq!(simulated_units(&value, DEFAULT_CU)?, expected);
        }
        assert_eq!(
            simulated_units(&json!({"err":null}), DEFAULT_CU)?,
            DEFAULT_CU
        );
        Ok(())
    }

    #[test]
    fn simulated_race_preserves_error_and_logs() {
        let value = json!({
            "err":{"InstructionError":[2,{"Custom":6102}]},
            "logs":["Program log: Instruction: FinalizeGone"]
        });
        let err = simulated_units(&value, DEFAULT_CU).unwrap_err();
        assert_eq!(classify(&err.to_string()), Category::NotReady);
    }

    #[test]
    fn priority_fee_percentile() {
        let fee = |prices: &[u64]| {
            let slots: Vec<_> = prices
                .iter()
                .map(|price| json!({"prioritizationFee":price}))
                .collect();
            priority_fee_from_slots(&slots, 100)
        };
        assert_eq!(fee(&[0, 0]), 100);
        assert_eq!(fee(&[1, 2]), 100);
        assert_eq!(fee(&[400, 0, 100, 300, 200]), 400);
        assert_eq!(fee(&[3_000_000]), 2_000_000);
    }

    #[test]
    fn adaptive_and_overrides() -> Result<()> {
        let c = config();
        assert!(!c.enabled && c.enable_cleanup && c.enable_close);
        for (duration, poll, cleanup) in [
            (None, 15000, 300000),
            (Some(300), 10000, 300000),
            (Some(3601), 15004, 300000),
            (Some(86400), 60000, 1800000),
        ] {
            assert_eq!(
                c.intervals(duration),
                (Duration::from_millis(poll), Duration::from_millis(cleanup))
            );
        }
        let c = CrankerConfig::parse(
            |name| match name {
                "CRANK_POLL_INTERVAL_MS" => Some("11".into()),
                "CLEANUP_MIN_INTERVAL_MS" => Some("22".into()),
                "ALT_RECLAIM_SCAN_LIMIT" => Some("0".into()),
                _ => None,
            },
            c.ids,
        )?;
        assert_eq!(
            c.intervals(Some(3600)),
            (Duration::from_millis(11), Duration::from_millis(22))
        );
        assert_eq!(c.alt_scan_limit, 0);
        assert!(
            CrankerConfig::parse(|k| (k == "CRANK_BATCH_SIZE").then(|| "0".into()), c.ids).is_err()
        );
        Ok(())
    }

    #[test]
    fn dry_run_never_initializes_signer() -> Result<()> {
        for (live, enabled) in [(false, true), (false, false), (true, false)] {
            assert!(
                EpochCranker::activate(live, enabled, || panic!(
                    "must not open SOLANA_KEYPAIR_PATH"
                ))?
                .is_none()
            );
        }
        Ok(())
    }

    #[test]
    fn rpc_categories() {
        for (s, c) in [
            ("Error Number: 6043", Category::AlreadyDone),
            ("custom program error: 0x17a1", Category::InvalidGateway),
            (r#"{"Custom": 6034}"#, Category::NotReady),
            (
                "Program log: Instruction: FinalizeGone Error Number: 6102",
                Category::NotReady,
            ),
            (
                "Program log: Instruction: CreateEpoch Error Number: 6102",
                Category::Real,
            ),
            ("cursor still 1/3", Category::Real),
            ("BlockhashNotFound", Category::NotReady),
        ] {
            assert_eq!(classify(s), c);
        }
    }

    fn bytes(disc: [u8; 8], size: usize) -> Vec<u8> {
        let mut raw = vec![0; size];
        raw[..8].copy_from_slice(&disc);
        raw
    }

    fn epoch(index: u64, count: u8) -> Vec<u8> {
        let mut raw = bytes([93, 83, 120, 89, 151, 138, 152, 108], 9408);
        raw[8..16].copy_from_slice(&index.to_le_bytes());
        raw[24..32].copy_from_slice(&500i64.to_le_bytes());
        raw[112] = count;
        raw[130] = epoch_pda(&ARIO_GAR_PROGRAM_ID, index).unwrap().1;
        raw
    }

    fn settings(current: u64) -> Vec<u8> {
        let mut raw = bytes([55, 100, 247, 91, 249, 175, 16, 171], 170);
        raw[40..48].copy_from_slice(&100i64.to_le_bytes());
        raw[48] = 50;
        raw[60] = 1;
        raw[61..69].copy_from_slice(&current.to_le_bytes());
        raw[166] = epoch_settings_pda(&ARIO_GAR_PROGRAM_ID).unwrap().1;
        raw
    }

    fn registry(count: u8) -> Vec<u8> {
        let mut raw = bytes([207, 115, 197, 33, 28, 106, 182, 209], 168056);
        raw[40] = count;
        for (i, slot) in raw[48..]
            .chunks_exact_mut(56)
            .take(count as usize)
            .enumerate()
        {
            slot[..32].fill(i as u8 + 1);
            slot[32] = 1;
        }
        raw
    }
    #[derive(Default)]
    struct Mock {
        accounts: BTreeMap<Pubkey, Vec<u8>>,
        txs: Vec<Vec<u8>>,
        slot_hashes: VecDeque<Value>,
        simulations: VecDeque<Value>,
        attempts: Vec<(u64, Vec<u8>)>,
        lookups: Vec<u8>,
        table_last_extended_slot: u64,
        table_contexts: VecDeque<u64>,
        send_slots: Vec<Option<u64>>,
        advance: bool,
        reject_once: bool,
    }
    type Shared = Arc<Mutex<Mock>>;
    fn encoded(owner: Pubkey, raw: &[u8]) -> Value {
        json!({"owner":owner.to_string(),"executable":false,"data":[STANDARD.encode(raw),"base64"]})
    }

    fn slot_hashes(context: u64, slot: u64) -> Value {
        let mut data = 2u64.to_le_bytes().to_vec();
        for s in [slot, slot - 3] {
            data.extend_from_slice(&s.to_le_bytes());
            data.extend_from_slice(&[1; 32]);
        }
        json!({"context":{"slot":context},"value":encoded(SYSVAR_OWNER,&data)})
    }

    fn stale_simulation(context: u64, slot: u64) -> Value {
        json!({"context":{"slot":context},"value":{
            "err":{"InstructionError":[2,"InvalidInstructionData"]},
            "logs":[format!("Program log: {slot} is not a recent slot")]
        }})
    }

    fn account(m: &Mock, key: &Value) -> Value {
        let key: Pubkey = key.as_str().unwrap().parse().unwrap();
        let payer = address(&SigningKey::from_bytes(&[7; 32]));
        if key == lookup_table_pda(&payer, 123).unwrap().0 {
            let mut raw = vec![0; 56];
            raw[0] = 1;
            raw[4..12].fill(255);
            raw[12..20].copy_from_slice(&m.table_last_extended_slot.to_le_bytes());
            raw[21] = 1;
            raw[22..54].copy_from_slice(payer.as_ref());
            raw.extend_from_slice(&m.lookups);
            return encoded(ALT_PROGRAM_ID, &raw);
        }
        m.accounts
            .get(&key)
            .map(|raw| encoded(ARIO_GAR_PROGRAM_ID, raw))
            .unwrap_or(Value::Null)
    }

    async fn rpc(State(state): State<Shared>, Json(req): Json<Value>) -> Json<Value> {
        let mut m = state.lock();
        let p = &req["params"];
        let result = match req["method"].as_str().unwrap() {
            "getAccountInfo" if p[0] == SLOT_HASHES => {
                assert_eq!(p[1], json!({"encoding":"base64","commitment":"finalized"}));
                m.slot_hashes
                    .pop_front()
                    .unwrap_or_else(|| slot_hashes(126, 123))
            }
            "getAccountInfo" => {
                let payer = address(&SigningKey::from_bytes(&[7; 32]));
                let table_key = lookup_table_pda(&payer, 123).unwrap().0.to_string();
                let slot = if p[0].as_str() == Some(table_key.as_str()) {
                    m.table_contexts.pop_front().unwrap_or(126)
                } else {
                    126
                };
                json!({"context":{"slot":slot},"value":account(&m,&p[0])})
            }
            "getMultipleAccounts" => {
                json!({"value":p[0].as_array().unwrap().iter().map(|k|account(&m,k)).collect::<Vec<_>>()})
            }
            "getProgramAccounts" => {
                let disc = bs58::decode(p[1]["filters"][0]["memcmp"]["bytes"].as_str().unwrap())
                    .into_vec()
                    .unwrap();
                Value::Array(m.accounts.iter()
                    .filter(|(_, data)| data.starts_with(&disc))
                    .map(|(key, data)| json!({
                        "pubkey":key.to_string(), "account":encoded(ARIO_GAR_PROGRAM_ID,data)
                    }))
                    .collect())
            }
            "getSlot" => json!(123),
            "getRecentPrioritizationFees" => json!([{"prioritizationFee":0}]),
            "simulateTransaction" => {
                assert_eq!(p[1]["encoding"], "base64");
                assert_eq!(p[1]["sigVerify"], false);
                assert_eq!(p[1]["replaceRecentBlockhash"], true);
                if let Some(context) = p[1]["minContextSlot"].as_u64() {
                    let wire = STANDARD.decode(p[0].as_str().unwrap()).unwrap();
                    m.attempts.push((context, wire));
                    if let Some(result) = m.simulations.pop_front() {
                        return Json(json!({"result":result}));
                    }
                    return Json(json!({"result":{"context":{"slot":context},
                        "value":{"err":null,"unitsConsumed":20000}}}));
                }
                json!({"value":{"err":null,"unitsConsumed":100000}})
            }
            "getLatestBlockhash" => {
                json!({"value":{"blockhash":Pubkey::new_from_array([3;32]).to_string()}})
            }
            "sendTransaction" => {
                let wire = STANDARD.decode(p[0].as_str().unwrap()).unwrap();
                assert_eq!(wire[65], 128);
                let signature = bs58::encode(&wire[1..65]).into_string();
                let mut cursor = 70 + wire[69] as usize * 32 + 32;
                let count = wire[cursor];
                cursor += 1;
                for _ in 0..count {
                    let n = wire[cursor + 1] as usize;
                    cursor += 2 + n;
                    let mut len = wire[cursor] as usize;
                    cursor += 1;
                    if len >= 128 {
                        len = (len & 127) + (wire[cursor] as usize * 128);
                        cursor += 1;
                    }
                    let data = &wire[cursor..cursor + len];
                    cursor += len;
                    if data.starts_with(&2u32.to_le_bytes()) && len >= 44 {
                        assert!(len <= 12 + 20 * 32);
                        m.lookups.extend_from_slice(&data[12..]);
                    }
                    if m.advance && (data.starts_with(&[43, 198]) || data.starts_with(&[240, 137]))
                    {
                        let index = u64::from_le_bytes(data[8..16].try_into().unwrap());
                        let raw = m
                            .accounts
                            .get_mut(&epoch_pda(&ARIO_GAR_PROGRAM_ID, index).unwrap().0)
                            .unwrap();
                        raw[if data[0] == 43 { 128 } else { 127 }] = 1;
                    }
                }
                m.txs.push(wire);
                m.send_slots.push(p[1]["minContextSlot"].as_u64());
                if std::mem::take(&mut m.reject_once) {
                    return Json(json!({"error":{"message":"InvalidGatewayAccount"}}));
                }
                json!(signature)
            }
            "getSignatureStatuses" => {
                json!({"value":[{"slot":123,"err":null,"confirmationStatus":"confirmed"}]})
            }
            other => panic!("unexpected {other}"),
        };
        Json(json!({"result":result}))
    }

    async fn fixture() -> Result<(Shared, EpochCranker)> {
        let state = Shared::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?).parse()?;
        let app = Router::new()
            .route("/", post(rpc))
            .with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let rpc =
            SolanaObserverClient::new(reqwest::Client::builder().no_proxy().build()?, endpoint);
        let mut cfg = config();
        cfg.enabled = true;
        cfg.enable_cleanup = false;
        cfg.alt_scan_limit = 0;
        let gar = cfg.ids.gar;
        {
            let mut m = state.lock();
            let mut data = bytes(GarSettings::DISCRIMINATOR, 281);
            data[157..189].fill(2);
            data[189..221].fill(3);
            m.accounts.insert(gar_settings_pda(&gar)?.0, data);
            m.accounts.insert(epoch_settings_pda(&gar)?.0, settings(8));
            m.accounts
                .insert(gateway_registry_pda(&gar)?.0, registry(24));
        }
        Ok((
            state,
            EpochCranker::new(cfg, rpc, SigningKey::from_bytes(&[7; 32]), Arc::default()),
        ))
    }

    #[tokio::test]
    async fn lifecycle_transitions() -> Result<()> {
        let (state, mut worker) = fixture().await?;
        let s = EpochSettings::decode(&settings(8))?;
        let gar = worker.cfg.ids.gar;
        let key = epoch_pda(&gar, 7)?.0;
        assert_eq!(worker.crank_epoch_step(&s, 800).await?.action, "create");
        state.lock().advance = true;
        state.lock().accounts.insert(key, epoch(7, 1));
        assert_eq!(
            worker.crank_epoch_step(&s, 400).await?.progress_fingerprint,
            "tally:0/1"
        );
        state.lock().reject_once = true;
        assert_eq!(worker.crank_epoch_step(&s, 400).await?.action, "prescribe");
        assert_eq!(state.lock().txs.len(), 4);
        state.lock().accounts.get_mut(&key).unwrap()[129] = 1;
        assert_eq!(
            worker.crank_epoch_step(&s, 400).await?.detail.as_deref(),
            Some("waiting_for_observations")
        );
        assert_eq!(worker.crank_epoch_step(&s, 500).await?.action, "distribute");
        let old = epoch_pda(&gar, 0)?.0;
        let mut data = epoch(0, 0);
        data[126] = 1;
        data[127] = 1;
        state.lock().accounts.insert(old, data);
        let observer = Pubkey::new_from_array([9; 32]);
        let (obs, bump) = observation_pda(&gar, 0, &observer)?;
        let mut data = bytes(OBSERVATION, 469);
        data[16..48].copy_from_slice(observer.as_ref());
        data[465] = bump;
        state.lock().accounts.insert(obs, data);
        assert_eq!(
            worker.crank_epoch_step(&s, 500).await?.action,
            "close_observation"
        );
        state.lock().accounts.get_mut(&old).unwrap()[131] = 1;
        assert_eq!(worker.crank_epoch_step(&s, 500).await?.action, "close");
        state.lock().accounts.remove(&old);
        assert_eq!(
            worker.crank_epoch_step(&s, 500).await?.detail.as_deref(),
            Some("epoch_complete")
        );
        Ok(())
    }

    #[tokio::test]
    async fn cursor_and_fingerprint_stop_drain() -> Result<()> {
        let (state, mut worker) = fixture().await?;
        let key = epoch_pda(&worker.cfg.ids.gar, 7)?.0;
        state.lock().accounts.insert(key, epoch(7, 1));
        assert!(
            worker
                .cycle()
                .await
                .unwrap_err()
                .to_string()
                .contains("did not advance")
        );
        assert_eq!(state.lock().txs.len(), 1);
        state.lock().accounts.insert(key, epoch(7, 0));
        worker.cycle().await?;
        assert_eq!(state.lock().txs.len(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn lookup_table_refreshes_stale_slot_before_sending() -> Result<()> {
        let (state, worker) = fixture().await?;
        {
            let mut m = state.lock();
            m.slot_hashes.push_back(slot_hashes(118, 111));
            m.simulations.push_back(stale_simulation(118, 111));
        }
        let (table, _) = worker.create_table(vec![worker.payer]).await?;
        assert_eq!(table.table_key, lookup_table_pda(&worker.payer, 123)?.0);
        let wire = |slot, units, hash| {
            compile_and_sign_v0_tx(
                &worker.signer,
                hash,
                &[
                    set_compute_unit_limit(units),
                    set_compute_unit_price(worker.cfg.priority_fee_micro_lamports),
                    ix_create_lookup_table(worker.payer, slot)?,
                ],
                &[],
            )
        };
        let m = state.lock();
        assert_eq!(
            m.attempts,
            [
                (118, wire(111, 60000, [0; 32])?),
                (126, wire(123, 60000, [0; 32])?)
            ]
        );
        assert_eq!(m.txs.len(), 2);
        assert_eq!(m.txs[0], wire(123, 24000, [3; 32])?);
        Ok(())
    }

    #[tokio::test]
    async fn lookup_table_waits_for_activation_slot_and_pins_prescription() -> Result<()> {
        let (state, mut worker) = fixture().await?;
        let key = epoch_pda(&worker.cfg.ids.gar, 7)?.0;
        {
            let mut m = state.lock();
            m.table_last_extended_slot = 50;
            m.table_contexts.extend([50, 51]);
            let mut data = epoch(7, 24);
            data[128] = 1;
            m.accounts.insert(key, data);
        }
        let s = EpochSettings::decode(&settings(8))?;
        assert_eq!(worker.crank_epoch_step(&s, 400).await?.action, "prescribe");
        let m = state.lock();
        // The finalized read at slot 50 matched every address but not activation.
        assert!(m.table_contexts.is_empty());
        assert_eq!(m.txs.len(), 4);
        assert_eq!(m.attempts.len(), 2);
        assert_eq!(m.attempts[1].0, 51);
        assert_eq!(m.send_slots, [None, None, None, Some(51)]);
        Ok(())
    }

    #[tokio::test]
    async fn lookup_table_retries_only_matching_slot_once() -> Result<()> {
        for (result, attempts, expected) in [
            (
                json!({"context":{"slot":126},"value":{"err":"BlockhashNotFound"}}),
                1,
                "BlockhashNotFound",
            ),
            (stale_simulation(126, 122), 1, "InvalidInstructionData"),
            (stale_simulation(126, 123), 2, "123 is not a recent slot"),
            (
                json!({"context":{"slot":125},"value":{"err":null}}),
                1,
                "behind SlotHashes",
            ),
        ] {
            let (state, worker) = fixture().await?;
            state.lock().simulations.extend([result.clone(), result]);
            let err = worker.create_table(vec![]).await.unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
            let m = state.lock();
            assert_eq!(m.attempts.len(), attempts);
            assert!(m.txs.is_empty());
        }
        let (state, worker) = fixture().await?;
        state.lock().reject_once = true;
        assert!(worker.create_table(vec![]).await.is_err());
        assert_eq!(state.lock().txs.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn lookup_table_rejects_invalid_slot_hashes() -> Result<()> {
        let (state, worker) = fixture().await?;
        let mut wrong_owner = slot_hashes(126, 123);
        wrong_owner["value"]["owner"] = json!(ALT_PROGRAM_ID.to_string());
        let mut wrong_encoding = slot_hashes(126, 123);
        wrong_encoding["value"]["data"][1] = json!("base58");
        for reply in [wrong_owner, wrong_encoding, slot_hashes(126, 126)] {
            state.lock().slot_hashes.push_back(reply);
            assert!(worker.create_table(vec![]).await.is_err());
        }
        let mut reply = slot_hashes(126, 123);
        for (count, len) in [(0u64, 8), (1, 47), (1, 49), (513, 8 + 513 * 40)] {
            let mut data = count.to_le_bytes().to_vec();
            data.resize(len, 0);
            reply["value"] = encoded(SYSVAR_OWNER, &data);
            state.lock().slot_hashes.push_back(reply.clone());
            assert!(worker.create_table(vec![]).await.is_err());
        }
        assert!(state.lock().attempts.is_empty());
        assert!(state.lock().txs.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn prescription_threshold_includes_name_registry() -> Result<()> {
        let (state, mut worker) = fixture().await?;
        let key = epoch_pda(&worker.cfg.ids.gar, 7)?.0;
        let s = EpochSettings::decode(&settings(8))?;
        for count in [23, 24] {
            let mut data = epoch(7, count);
            data[128] = 1;
            state.lock().accounts.insert(key, data);
            worker.crank_epoch_step(&s, 400).await?;
            let mut m = state.lock();
            assert_eq!(m.txs.len(), if count == 23 { 1 } else { 4 });
            if count == 24 {
                assert_eq!(m.lookups.len(), 25 * 32);
                assert_eq!(
                    &m.lookups[24 * 32..],
                    name_registry_pda(&worker.cfg.ids.arns)?.0.as_ref()
                );
            }
            m.txs.clear();
        }
        Ok(())
    }

    #[tokio::test]
    async fn cleanup_budget_spans_dust_scans() -> Result<()> {
        let (state, mut worker) = fixture().await?;
        let gar = worker.cfg.ids.gar;
        let op = Pubkey::new_from_array([1; 32]);
        let owner = Pubkey::new_from_array([2; 32]);
        let mut data = bytes(Delegation::DISCRIMINATOR, 108);
        data[8..40].copy_from_slice(op.as_ref());
        data[40..72].copy_from_slice(owner.as_ref());
        state
            .lock()
            .accounts
            .insert(delegation_pda(&gar, &op, &owner)?.0, data);
        for i in 0..3u64 {
            let mut data = bytes(Withdrawal::DISCRIMINATOR, 111);
            data[8..40].copy_from_slice(owner.as_ref());
            data[40..48].copy_from_slice(&i.to_le_bytes());
            state
                .lock()
                .accounts
                .insert(withdrawal_pda(&gar, &owner, i)?.0, data);
        }
        assert_eq!(worker.run_cleanup(0, 0).await, 0);
        worker.cfg.enable_cleanup = true;
        worker.cfg.max_cleanup_txs_per_cycle = 2;
        assert_eq!(worker.run_cleanup(0, 0).await, 2);
        assert_eq!(state.lock().txs.len(), 2);
        Ok(())
    }
}
