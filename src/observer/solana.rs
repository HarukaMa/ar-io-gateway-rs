use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::{Client, Url};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;
use tokio::time::timeout;

pub const ARIO_CORE_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("73YoECm6NKXpVRoe5f1Q9BcP5DJGPFUjnFy6AxBE5Nvh");
pub const ARIO_GAR_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("89fNiiwgpFSPHKuqfNUkgYTYjtAJAhyqHjXmgXeppGpf");
pub const ARIO_ARNS_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("2yCUx5edFvUrkibYaUa2ZXWyx9kuJkS8CwyzsgHPWdZZ");
pub const ARIO_ANT_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("2MWexMHfMhGJwMHv9Qm9YAVCqjUFUJwDJAysW4oCUGk5");

const MAX_GATEWAYS: usize = 3000;
const MAX_OBSERVERS: usize = 50;
const MAX_NAMES: usize = 2;
pub const BITMAP_BYTES: usize = MAX_GATEWAYS / 8;
const SETTINGS: [u8; 8] = [55, 100, 247, 91, 249, 175, 16, 171];
const EPOCH: [u8; 8] = [93, 83, 120, 89, 151, 138, 152, 108];
pub(super) const OBSERVATION: [u8; 8] = [109, 190, 190, 95, 28, 172, 243, 74];
const REGISTRY: [u8; 8] = [207, 115, 197, 33, 28, 106, 182, 209];
pub(super) const GATEWAY: [u8; 8] = [210, 132, 162, 254, 10, 224, 45, 86];
pub(super) const ARNS_RECORD: [u8; 8] = [53, 158, 42, 125, 7, 132, 104, 188];

pub(super) fn pda(program: &Pubkey, seeds: &[&[u8]]) -> Result<(Pubkey, u8)> {
    Pubkey::try_find_program_address(seeds, program).context("no canonical Solana PDA")
}

pub fn epoch_settings_pda(gar_program: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(gar_program, &[b"epoch_settings"])
}

pub fn epoch_pda(gar_program: &Pubkey, epoch_index: u64) -> Result<(Pubkey, u8)> {
    pda(gar_program, &[b"epoch", &epoch_index.to_le_bytes()])
}

pub fn observation_pda(
    gar_program: &Pubkey,
    epoch_index: u64,
    observer: &Pubkey,
) -> Result<(Pubkey, u8)> {
    pda(
        gar_program,
        &[
            b"observation",
            &epoch_index.to_le_bytes(),
            observer.as_ref(),
        ],
    )
}

pub fn gateway_registry_pda(gar_program: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(gar_program, &[b"gateway_registry"])
}

pub fn gateway_pda(gar_program: &Pubkey, operator: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(gar_program, &[b"gateway", operator.as_ref()])
}

pub fn name_registry_pda(arns_program: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(arns_program, &[b"name_registry"])
}

pub fn arns_record_pda(arns_program: &Pubkey, name_hash: &[u8; 32]) -> Result<(Pubkey, u8)> {
    pda(arns_program, &[b"arns_record", name_hash])
}

fn check_layout(bytes: &[u8], size: usize, discriminator: [u8; 8]) -> Result<()> {
    ensure!(
        bytes.len() == size,
        "invalid Solana account length {}, expected {size}",
        bytes.len()
    );
    ensure!(
        bytes.starts_with(&discriminator),
        "invalid Solana account discriminator"
    );
    Ok(())
}

#[derive(Debug, Clone)]
pub struct EpochSettings {
    pub epoch_duration: i64,
    pub prescribed_observer_count: u8,
    pub prescribed_name_count: u8,
    pub enabled: bool,
    pub current_epoch_index: u64,
    pub genesis_timestamp: i64,
    pub bump: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochParams {
    pub active_epoch_index: u64,
    pub epoch_start_ms: i64,
    pub epoch_end_ms: i64,
    pub epoch_start_height: u64,
}

impl EpochSettings {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_layout(bytes, 170, SETTINGS)?;
        ensure!(bytes[60] <= 1, "invalid epoch enabled flag");
        Ok(Self {
            epoch_duration: i64::from_le_bytes(bytes[40..48].try_into().unwrap()),
            prescribed_observer_count: bytes[48],
            prescribed_name_count: bytes[49],
            enabled: bytes[60] != 0,
            current_epoch_index: u64::from_le_bytes(bytes[61..69].try_into().unwrap()),
            genesis_timestamp: i64::from_le_bytes(bytes[69..77].try_into().unwrap()),
            bump: bytes[166],
        })
    }

    pub fn epoch_params(&self) -> Result<EpochParams> {
        // The cranker increments current_epoch_index after creating the epoch.
        let active_epoch_index = self.current_epoch_index.saturating_sub(1);
        let duration = self.epoch_duration;
        let start = i64::try_from(active_epoch_index)?
            .checked_mul(duration)
            .and_then(|elapsed| self.genesis_timestamp.checked_add(elapsed))
            .context("epoch start overflow")?;
        Ok(EpochParams {
            active_epoch_index,
            epoch_start_ms: start.checked_mul(1000).context("epoch start ms overflow")?,
            epoch_end_ms: start
                .checked_add(duration)
                .and_then(|end| end.checked_mul(1000))
                .context("epoch end ms overflow")?,
            epoch_start_height: 0,
        })
    }
}

#[derive(Debug, Clone)]
pub struct EpochAccount {
    pub epoch_index: u64,
    pub start_timestamp: i64,
    pub end_timestamp: i64,
    pub active_gateway_count: u32,
    pub observer_count: u8,
    pub name_count: u8,
    pub prescriptions_done: bool,
    pub bump: u8,
    pub prescribed_observers: Vec<Pubkey>,
    pub prescribed_observer_gateways: Vec<Pubkey>,
    pub prescribed_names: Vec<[u8; 32]>,
    pub has_observed: [u8; 7],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochObservationStatus {
    pub prescribed: bool,
    pub observer_idx: Option<usize>,
    pub already_observed: bool,
    pub window_open: bool,
    pub end_timestamp_sec: i64,
}

impl EpochAccount {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_layout(bytes, 9408, EPOCH)?;
        let active_gateway_count = u32::from_le_bytes(bytes[112..116].try_into().unwrap());
        let observer_count = bytes[124];
        let name_count = bytes[125];
        ensure!(
            active_gateway_count as usize <= MAX_GATEWAYS
                && observer_count as usize <= MAX_OBSERVERS
                && name_count as usize <= MAX_NAMES,
            "invalid epoch counts"
        );
        // Fixed arrays follow 3000 u16 failure counters. Only the prefixes are prescribed.
        let keys = |slice: &[u8]| {
            slice
                .chunks_exact(32)
                .take(observer_count as usize)
                .map(|key| Pubkey::new_from_array(key.try_into().unwrap()))
                .collect()
        };
        Ok(Self {
            epoch_index: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            start_timestamp: i64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            end_timestamp: i64::from_le_bytes(bytes[24..32].try_into().unwrap()),
            active_gateway_count,
            observer_count,
            name_count,
            prescriptions_done: bytes[129] != 0,
            bump: bytes[130],
            prescribed_observers: keys(&bytes[6132..7732]),
            prescribed_observer_gateways: keys(&bytes[7732..9332]),
            prescribed_names: bytes[9332..9396]
                .chunks_exact(32)
                .take(name_count as usize)
                .map(|h| h.try_into().unwrap())
                .collect(),
            has_observed: bytes[9396..9403].try_into().unwrap(),
        })
    }

    pub fn observation_status(&self, observer: &Pubkey, now_sec: i64) -> EpochObservationStatus {
        let observer_idx = self
            .prescribed_observers
            .iter()
            .position(|key| key == observer);
        EpochObservationStatus {
            prescribed: observer_idx.is_some(),
            observer_idx,
            already_observed: observer_idx
                .is_some_and(|i| self.has_observed[i / 8] & (1 << (i % 8)) != 0),
            window_open: now_sec < self.end_timestamp,
            end_timestamp_sec: self.end_timestamp,
        }
    }

    pub fn shared_entropy(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(format!(
            "ar-io-solana-epoch-entropy:v1\nepochIndex={}\nobservers=",
            self.epoch_index
        ));
        // The observer hashes base58 text including a trailing comma, not key bytes.
        for observer in &self.prescribed_observers {
            hash.update(observer.to_string());
            hash.update(b",");
        }
        hash.update(b"\nnameHashes=");
        for name_hash in &self.prescribed_names {
            hash.update(name_hash);
        }
        hash.finalize().into()
    }
}

#[derive(Debug, Clone)]
pub struct ObservationAccount {
    pub epoch_index: u64,
    pub observer: Pubkey,
    pub gateway_results: [u8; BITMAP_BYTES],
    pub gateway_count: u16,
    pub report_tx_id: [u8; 32],
    pub submitted_at: i64,
    pub bump: u8,
}

impl ObservationAccount {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_layout(bytes, 469, OBSERVATION)?;
        let gateway_count = u16::from_le_bytes(bytes[423..425].try_into().unwrap());
        ensure!(
            gateway_count as usize <= MAX_GATEWAYS,
            "invalid observation gateway count"
        );
        Ok(Self {
            epoch_index: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            observer: Pubkey::new_from_array(bytes[16..48].try_into().unwrap()),
            gateway_results: bytes[48..423].try_into().unwrap(),
            gateway_count,
            report_tx_id: bytes[425..457].try_into().unwrap(),
            submitted_at: i64::from_le_bytes(bytes[457..465].try_into().unwrap()),
            bump: bytes[465],
        })
    }
}

#[derive(Debug, Clone)]
pub struct GatewayRegistrySlot {
    pub operator: Pubkey,
    pub start_timestamp: i64,
    pub status: u8,
    pub slot_index: u32,
}

pub fn decode_gateway_registry(bytes: &[u8]) -> Result<Vec<GatewayRegistrySlot>> {
    check_layout(bytes, 168_056, REGISTRY)?;
    ensure!(
        matches!(&bytes[168_048..168_051], [0, 0, 0] | [1, 0, 0]),
        "unsupported gateway registry schema"
    );
    let count = u32::from_le_bytes(bytes[40..44].try_into().unwrap()) as usize;
    ensure!(count <= MAX_GATEWAYS, "gateway registry over capacity");
    let mut seen = BTreeSet::new();
    let mut slots = Vec::with_capacity(count);
    for (i, slot) in bytes[48..].chunks_exact(56).take(count).enumerate() {
        let operator = Pubkey::new_from_array(slot[..32].try_into().unwrap());
        // Keep even empty slots here: filtering would renumber the bitmap.
        ensure!(
            operator == Pubkey::default() || seen.insert(operator),
            "duplicate gateway operator"
        );
        ensure!(
            slot[48] <= 2 && slot[49] <= 1,
            "invalid gateway registry state"
        );
        slots.push(GatewayRegistrySlot {
            operator,
            start_timestamp: i64::from_le_bytes(slot[40..48].try_into().unwrap()),
            status: slot[48],
            slot_index: i as u32,
        });
    }
    Ok(slots)
}

// Gateway and ArnsRecord have variable-length Borsh fields within their allocations.
pub(super) struct Fields<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) cursor: usize,
}

impl<'a> Fields<'a> {
    pub(super) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        crate::take(self.bytes, &mut self.cursor, len, "Solana account field")
    }

    pub(super) fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub(super) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub(super) fn string(&mut self, max: usize) -> Result<&'a str> {
        let len = self.u32()? as usize;
        ensure!(len <= max, "oversized Solana account string");
        Ok(std::str::from_utf8(self.take(len)?)?)
    }
    pub(super) fn flag(&mut self) -> Result<bool> {
        let flag = self.byte()?;
        ensure!(flag <= 1, "invalid Solana account flag");
        Ok(flag == 1)
    }
    fn skip_option(&mut self, len: usize) -> Result<()> {
        if self.flag()? {
            self.take(len)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct GatewayAccount {
    pub operator: Pubkey,
    pub observer_address: Pubkey,
    pub fqdn: String,
    pub port: u16,
    pub protocol: u8,
    pub status: u8,
    pub start_timestamp: i64,
    pub slot_index: u32,
    pub bump: u8,
}

impl GatewayAccount {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.starts_with(&GATEWAY),
            "invalid Solana account discriminator"
        );
        let mut fields = Fields { bytes, cursor: 8 };
        let operator = Pubkey::new_from_array(fields.take(32)?.try_into().unwrap());
        fields.string(64)?;
        let fqdn = fields.string(128)?.to_owned();
        let port = u16::from_le_bytes(fields.take(2)?.try_into().unwrap());
        let protocol = fields.byte()?;
        ensure!(protocol <= 1, "invalid gateway protocol");
        fields.string(256)?;
        fields.string(256)?;
        fields.take(16)?;
        let status = fields.byte()?;
        ensure!(status <= 2, "invalid gateway status");
        let start_timestamp = i64::from_le_bytes(fields.take(8)?.try_into().unwrap());
        fields.skip_option(8)?;
        fields.take(8 + 22 + 56)?; // leave duration, stats, weights
        fields.flag()?;
        fields.take(2 + 8)?;
        fields.flag()?;
        fields.skip_option(2)?;
        fields.skip_option(8)?;
        let slot_index = fields.u32()?;
        fields.byte()?;
        let observer_address = Pubkey::new_from_array(fields.take(32)?.try_into().unwrap());
        fields.take(16)?;
        let bump = fields.byte()?;
        let version = fields.take(3)?;
        ensure!(version[0] == 1, "unsupported gateway schema {version:?}");
        Ok(Self {
            operator,
            observer_address,
            fqdn,
            port,
            protocol,
            status,
            start_timestamp,
            slot_index,
            bump,
        })
    }
}

fn decode_arns_name(bytes: &[u8], program: &Pubkey, address: &Pubkey) -> Result<String> {
    ensure!(
        bytes.starts_with(&ARNS_RECORD),
        "invalid ArNS discriminator"
    );
    let mut fields = Fields { bytes, cursor: 8 };
    let hash: &[u8; 32] = fields.take(32)?.try_into().unwrap();
    fields.take(64)?;
    let purchase_type = fields.byte()?;
    fields.take(8)?;
    let leased = fields.flag()?;
    ensure!(
        matches!((purchase_type, leased), (0, true) | (1, false)),
        "invalid ArNS purchase"
    );
    if leased {
        fields.take(8)?;
    }
    fields.take(2 + 8)?;
    let bump = fields.byte()?;
    let name = fields.string(64)?;
    let version = fields.take(3)?;
    ensure!(version[0] == 1, "unsupported ArNS schema {version:?}");
    ensure!(
        Sha256::digest(name.to_lowercase().as_bytes()).as_slice() == hash
            && arns_record_pda(program, hash)? == (*address, bump),
        "ArNS name or PDA mismatch"
    );
    Ok(name.to_owned())
}

pub fn is_valid_arns_hostname(name: &str) -> bool {
    Url::parse(&format!("https://{name}.invalid/")).is_ok()
}

fn prepare_arns_names(mut names: Vec<String>) -> Vec<String> {
    names.retain(|name| !name.is_empty() && is_valid_arns_hostname(name));
    names.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    names.dedup();
    names
}

pub(super) fn select_arns_names(names: &[String], entropy: &[u8; 32], count: usize) -> Vec<String> {
    if count >= names.len() {
        return names.to_vec();
    }
    let mut selected = Vec::with_capacity(count);
    let mut used = BTreeSet::new();
    let mut hash = Sha256::digest(entropy);
    for _ in 0..count {
        let mut index = u32::from_be_bytes(hash[..4].try_into().unwrap()) as usize % names.len();
        while !used.insert(index) {
            index = (index + 1) % names.len();
        }
        selected.push(names[index].clone());
        hash = Sha256::digest(hash);
    }
    selected
}

#[derive(Debug)]
pub struct ObservationGateways {
    pub addresses: Vec<String>,
    pub gateway_count: u16,
}

pub fn resolve_observation_gateway_count(
    slots: &[GatewayRegistrySlot],
    active_gateway_count: u32,
    epoch_start_timestamp: i64,
    epoch_index: u64,
) -> Result<ObservationGateways> {
    ensure!(
        slots.len() <= MAX_GATEWAYS,
        "gateway registry over capacity"
    );
    ensure!(
        !slots
            .iter()
            .any(|s| s.start_timestamp == epoch_start_timestamp),
        "ambiguous gateway join at epoch {epoch_index} start"
    );
    let prior = slots
        .iter()
        .filter(|s| s.start_timestamp < epoch_start_timestamp)
        .count();
    ensure!(
        prior == active_gateway_count as usize,
        "gateway registry reordered during epoch {epoch_index}"
    );
    Ok(ObservationGateways {
        addresses: slots.iter().map(|s| s.operator.to_string()).collect(),
        gateway_count: active_gateway_count as u16,
    })
}

pub fn build_observation_bitmap(
    registry_addresses: &[String],
    failed_gateways: &[String],
    active_gateway_count: u16,
) -> Result<[u8; BITMAP_BYTES]> {
    let count = active_gateway_count as usize;
    ensure!(
        count <= registry_addresses.len() && registry_addresses.len() <= MAX_GATEWAYS,
        "invalid observation bitmap length"
    );
    let failed: BTreeSet<_> = failed_gateways.iter().collect();
    let mut bitmap = [0xff; BITMAP_BYTES];
    for i in 0..MAX_GATEWAYS {
        if i >= count || failed.contains(&registry_addresses[i]) {
            bitmap[i / 8] &= !(1 << (i % 8));
        }
    }
    Ok(bitmap)
}

pub fn encode_report_tx_id(id: &str) -> Result<[u8; 32]> {
    if id.is_empty() {
        return Ok([0; 32]);
    }
    ensure!(
        id.len() == 43,
        "expected 43-character report transaction ID"
    );
    let mut bytes = [0; 32];
    ensure!(
        URL_SAFE_NO_PAD.decode_slice(id, &mut bytes)? == 32,
        "invalid report transaction ID"
    );
    Ok(bytes)
}

#[derive(Debug)]
pub struct GatewayHosts {
    pub expected_wallets: BTreeMap<String, Vec<String>>,
    pub registry_slots: Vec<GatewayRegistrySlot>,
}

#[derive(Debug)]
pub struct AccountInfo {
    pub owner: Pubkey,
    pub data: Vec<u8>,
}

impl AccountInfo {
    fn owned_by(self, program: Pubkey) -> Result<Vec<u8>> {
        ensure!(self.owner == program, "Solana account owner mismatch");
        Ok(self.data)
    }
}

#[derive(Deserialize)]
pub(super) struct EncodedAccount {
    owner: String,
    data: (String, String),
    executable: bool,
    space: Option<usize>,
}

impl EncodedAccount {
    pub(super) fn decode(self) -> Result<AccountInfo> {
        ensure!(
            !self.executable && self.data.1 == "base64",
            "invalid Solana account encoding or type"
        );
        let data = STANDARD.decode(self.data.0)?;
        ensure!(
            self.space.is_none_or(|size| size == data.len()),
            "Solana account space mismatch"
        );
        Ok(AccountInfo {
            owner: self.owner.parse()?,
            data,
        })
    }
}

#[derive(Deserialize)]
struct RpcResult<T> {
    result: Option<T>,
    error: Option<Value>,
}

#[derive(Deserialize)]
struct AccountResult<T> {
    value: T,
}

#[derive(Deserialize)]
struct SlotContext {
    slot: u64,
}

#[derive(Deserialize)]
struct ContextAccountResult<T> {
    context: SlotContext,
    value: T,
}

#[derive(Deserialize)]
pub(super) struct ProgramAccount {
    pub(super) pubkey: String,
    pub(super) account: EncodedAccount,
}

#[derive(Clone)]
pub struct SolanaObserverClient {
    client: Client,
    endpoint: Url,
    pub gar_program: Pubkey,
    pub arns_program: Pubkey,
}

impl SolanaObserverClient {
    pub fn new(client: Client, endpoint: Url) -> Self {
        Self {
            client,
            endpoint,
            gar_program: ARIO_GAR_PROGRAM_ID,
            arns_program: ARIO_ARNS_PROGRAM_ID,
        }
    }

    pub(super) async fn rpc<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        let max_bytes = if method == "getProgramAccounts" {
            64 * 1024 * 1024
        } else {
            1024 * 1024
        };
        timeout(Duration::from_secs(15), async {
            let mut response = self
                .client
                .post(self.endpoint.clone())
                .json(&json!({
                    "jsonrpc":"2.0","id":1,"method":method,"params":params
                }))
                .send()
                .await
                .map_err(reqwest::Error::without_url)?
                .error_for_status()
                .map_err(reqwest::Error::without_url)?;
            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(reqwest::Error::without_url)?
            {
                ensure!(
                    body.len() + chunk.len() <= max_bytes,
                    "{method} response too large"
                );
                body.extend_from_slice(&chunk);
            }
            let reply: RpcResult<T> = serde_json::from_slice(&body)?;
            if let Some(error) = reply.error {
                anyhow::bail!("{method} RPC error: {error}");
            }
            reply.result.context("missing Solana RPC result")
        })
        .await
        .with_context(|| format!("Solana {method} timed out"))?
    }

    pub async fn get_account_info(
        &self,
        address: &Pubkey,
        commitment: &str,
    ) -> Result<Option<AccountInfo>> {
        let result: AccountResult<Option<EncodedAccount>> = self
            .rpc(
                "getAccountInfo",
                json!([
                    address.to_string(),{"encoding":"base64","commitment":commitment}
                ]),
            )
            .await?;
        result.value.map(EncodedAccount::decode).transpose()
    }

    pub async fn get_account_info_with_slot(
        &self,
        address: &Pubkey,
        commitment: &str,
    ) -> Result<Option<(AccountInfo, u64)>> {
        let result: ContextAccountResult<Option<EncodedAccount>> = self
            .rpc(
                "getAccountInfo",
                json!([
                    address.to_string(),{"encoding":"base64","commitment":commitment}
                ]),
            )
            .await?;
        result
            .value
            .map(EncodedAccount::decode)
            .transpose()
            .map(|account| account.map(|account| (account, result.context.slot)))
    }

    pub async fn get_multiple_accounts(
        &self,
        addresses: &[Pubkey],
        commitment: &str,
    ) -> Result<Vec<Option<AccountInfo>>> {
        let mut accounts = Vec::with_capacity(addresses.len());
        for batch in addresses.chunks(100) {
            let keys: Vec<_> = batch.iter().map(ToString::to_string).collect();
            let result: AccountResult<Vec<Option<EncodedAccount>>> = self
                .rpc(
                    "getMultipleAccounts",
                    json!([
                        keys,{"encoding":"base64","commitment":commitment}
                    ]),
                )
                .await?;
            ensure!(
                result.value.len() == batch.len(),
                "Solana account batch length mismatch"
            );
            for account in result.value {
                accounts.push(account.map(EncodedAccount::decode).transpose()?);
            }
        }
        Ok(accounts)
    }

    pub async fn fetch_epoch_settings(&self) -> Result<EpochSettings> {
        let (address, bump) = epoch_settings_pda(&self.gar_program)?;
        let data = self
            .get_account_info(&address, "confirmed")
            .await?
            .context("missing EpochSettings")?
            .owned_by(self.gar_program)?;
        let settings = EpochSettings::decode(&data)?;
        ensure!(settings.bump == bump, "EpochSettings bump mismatch");
        Ok(settings)
    }

    pub async fn fetch_epoch_params(&self) -> Result<EpochParams> {
        self.fetch_epoch_settings().await?.epoch_params()
    }

    async fn read_epoch(&self, epoch_index: u64, commitment: &str) -> Result<Option<EpochAccount>> {
        let (address, bump) = epoch_pda(&self.gar_program, epoch_index)?;
        let Some(account) = self.get_account_info(&address, commitment).await? else {
            return Ok(None);
        };
        let epoch = EpochAccount::decode(&account.owned_by(self.gar_program)?)?;
        ensure!(
            epoch.epoch_index == epoch_index && epoch.bump == bump,
            "epoch index or bump mismatch"
        );
        Ok(Some(epoch))
    }

    pub async fn fetch_epoch(&self, epoch_index: u64) -> Result<EpochAccount> {
        self.read_epoch(epoch_index, "confirmed")
            .await?
            .with_context(|| format!("missing epoch {epoch_index}"))
    }

    pub async fn get_observer_prescription(
        &self,
        epoch_index: u64,
        observer: &Pubkey,
    ) -> Result<Option<bool>> {
        let epoch = self.read_epoch(epoch_index, "finalized").await?;
        Ok(epoch
            .filter(|e| e.prescriptions_done)
            .map(|e| e.prescribed_observers.contains(observer)))
    }

    pub async fn get_epoch_observation_status(
        &self,
        epoch_index: u64,
        observer: &Pubkey,
    ) -> Result<EpochObservationStatus> {
        // SDK status comes from the Epoch's hasObserved bits, not Observation PDA existence.
        let epoch = self.fetch_epoch(epoch_index).await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        Ok(epoch.observation_status(observer, now as i64))
    }

    pub async fn fetch_observation(
        &self,
        epoch_index: u64,
        observer: &Pubkey,
    ) -> Result<Option<ObservationAccount>> {
        let (address, bump) = observation_pda(&self.gar_program, epoch_index, observer)?;
        let Some(account) = self.get_account_info(&address, "confirmed").await? else {
            return Ok(None);
        };
        let observation = ObservationAccount::decode(&account.owned_by(self.gar_program)?)?;
        ensure!(
            observation.epoch_index == epoch_index
                && observation.observer == *observer
                && observation.bump == bump,
            "observation PDA mismatch"
        );
        Ok(Some(observation))
    }

    pub async fn fetch_gateway_registry(&self) -> Result<Vec<GatewayRegistrySlot>> {
        let (address, _) = gateway_registry_pda(&self.gar_program)?;
        let data = self
            .get_account_info(&address, "confirmed")
            .await?
            .context("missing gateway registry")?
            .owned_by(self.gar_program)?;
        decode_gateway_registry(&data)
    }

    pub async fn fetch_gateway_hosts(&self) -> Result<GatewayHosts> {
        let registry_slots = self.fetch_gateway_registry().await?;
        let mut expected_wallets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for batch in registry_slots.chunks(100) {
            let (keys, bumps): (Vec<_>, Vec<_>) = batch
                .iter()
                .map(|slot| gateway_pda(&self.gar_program, &slot.operator))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .unzip();
            let accounts = self.get_multiple_accounts(&keys, "confirmed").await?;
            for ((slot, bump), account) in batch.iter().zip(bumps).zip(accounts) {
                let Some(account) = account else { continue };
                let gateway = GatewayAccount::decode(&account.owned_by(self.gar_program)?)?;
                ensure!(
                    gateway.operator == slot.operator
                        && gateway.slot_index == slot.slot_index
                        && gateway.bump == bump,
                    "gateway registry linkage mismatch"
                );
                // SDK maps both Leaving and Gone to 'leaving'.
                if gateway.status == 0 && !gateway.fqdn.is_empty() {
                    expected_wallets
                        .entry(gateway.fqdn)
                        .or_default()
                        .push(gateway.operator.to_string());
                }
            }
        }
        Ok(GatewayHosts {
            expected_wallets,
            registry_slots,
        })
    }

    pub async fn derive_shared_epoch_entropy(&self, epoch_index: u64) -> Result<[u8; 32]> {
        Ok(self.fetch_epoch(epoch_index).await?.shared_entropy())
    }

    pub async fn fetch_prescribed_names(&self, epoch_index: u64) -> Result<Vec<String>> {
        let epoch = self.fetch_epoch(epoch_index).await?;
        let mut names = Vec::new();
        for hash in epoch.prescribed_names {
            if hash == [0; 32] {
                continue;
            }
            let (address, _) = arns_record_pda(&self.arns_program, &hash)?;
            if let Some(account) = self.get_account_info(&address, "confirmed").await? {
                let name = decode_arns_name(
                    &account.owned_by(self.arns_program)?,
                    &self.arns_program,
                    &address,
                )?;
                if is_valid_arns_hostname(&name) {
                    names.push(name);
                }
            }
        }
        Ok(names)
    }

    pub(super) async fn fetch_arns_names(&self) -> Result<Vec<String>> {
        let accounts: Vec<ProgramAccount> = self.rpc("getProgramAccounts",json!([
            self.arns_program.to_string(),{"encoding":"base64","commitment":"confirmed",
            "filters":[{"memcmp":{"offset":0,"bytes":bs58::encode(ARNS_RECORD).into_string()}}]}
        ])).await?;
        let mut names = Vec::with_capacity(accounts.len());
        for entry in accounts {
            let address = entry.pubkey.parse()?;
            let data = entry.account.decode()?.owned_by(self.arns_program)?;
            if let Ok(name) = decode_arns_name(&data, &self.arns_program, &address) {
                names.push(name);
            }
        }
        Ok(prepare_arns_names(names))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pda_vectors_from_solana_kit_and_sdk_4_5_2() -> Result<()> {
        let gar = &ARIO_GAR_PROGRAM_ID;
        let arns = &ARIO_ARNS_PROGRAM_ID;
        let key = &ARIO_CORE_PROGRAM_ID;
        for ((pda, bump), expected, expected_bump) in [
            (
                epoch_settings_pda(gar)?,
                "4ND8kdoEJ4eqiaoHndUFZhRWymkusDpHR7X2qoadVU5G",
                255,
            ),
            (
                epoch_pda(gar, 513)?,
                "AUJCQujdRaxDdhacyCgsXmqGCZAfRUr6RAav8hQsxkQJ",
                255,
            ),
            (
                observation_pda(gar, 513, key)?,
                "9MXQaLYvetzqinh1QUZFjjfmnyKgrmcTKp9nN3Ss6XEj",
                254,
            ),
            (
                gateway_registry_pda(gar)?,
                "3KYSK1xZ5zoLSMXtGCSXEpsRPishvhn6KEjjFgwp3SEJ",
                254,
            ),
            (
                gateway_pda(gar, key)?,
                "DZBwUVQbYzPrAh4xq31bopiKH2NXqZNHPettHKXmByWz",
                255,
            ),
            (
                name_registry_pda(arns)?,
                "N55cQyNRCgpCdFg8EGMdEmKY7gu1JujcfLaRMv4kVBK",
                255,
            ),
            (
                arns_record_pda(arns, &[7; 32])?,
                "Du24gzZFeFzyqhT6ojXC4irUFrypdAKKyXbXfPJXV6qS",
                255,
            ),
        ] {
            assert_eq!(pda.to_string(), expected);
            assert_eq!(bump, expected_bump);
        }
        Ok(())
    }

    fn account(discriminator: [u8; 8], size: usize) -> Vec<u8> {
        let mut data = vec![0; size];
        data[..8].copy_from_slice(&discriminator);
        data
    }

    fn check_rejections<T>(mut data: Vec<u8>, decode: fn(&[u8]) -> Result<T>) {
        assert!(decode(&data[1..]).is_err());
        data[0] ^= 1;
        assert!(decode(&data).is_err());
        data[0] ^= 1;
        data.push(0);
        assert!(decode(&data).is_err());
    }

    #[test]
    fn epoch_settings_point_to_next_epoch_and_floor_at_genesis() -> Result<()> {
        let mut data = account(SETTINGS, 170);
        data[40..48].copy_from_slice(&60_i64.to_le_bytes());
        data[48] = 5;
        data[49] = 2;
        data[60] = 1;
        data[69..77].copy_from_slice(&1000_i64.to_le_bytes());
        data[166] = 255;
        for (current, active) in [(0_u64, 0), (1, 0), (2, 1), (513, 512)] {
            data[61..69].copy_from_slice(&current.to_le_bytes());
            let settings = EpochSettings::decode(&data)?;
            assert!(settings.enabled);
            assert_eq!(
                (
                    settings.prescribed_observer_count,
                    settings.prescribed_name_count,
                    settings.bump
                ),
                (5, 2, 255)
            );
            let start = (1000 + active as i64 * 60) * 1000;
            assert_eq!(
                settings.epoch_params()?,
                EpochParams {
                    active_epoch_index: active,
                    epoch_start_ms: start,
                    epoch_end_ms: start + 60_000,
                    epoch_start_height: 0
                }
            );
        }
        check_rejections(data, EpochSettings::decode);
        Ok(())
    }

    #[test]
    fn epoch_prescription_entropy_and_observation_bits() -> Result<()> {
        let mut data = account(EPOCH, 9408);
        data[8..16].copy_from_slice(&513_u64.to_le_bytes());
        data[16..24].copy_from_slice(&90_i64.to_le_bytes());
        data[24..32].copy_from_slice(&150_i64.to_le_bytes());
        data[112..116].copy_from_slice(&3000_u32.to_le_bytes());
        data[124] = 1;
        data[125] = 1;
        data[129] = 1;
        data[130] = 255;
        data[6132..6164].copy_from_slice(ARIO_CORE_PROGRAM_ID.as_ref());
        data[7732..7764].copy_from_slice(ARIO_GAR_PROGRAM_ID.as_ref());
        data[9332..9364].fill(7);
        data[9364..9396].fill(8);
        let epoch = EpochAccount::decode(&data)?;
        assert!(epoch.prescriptions_done);
        assert_eq!(
            (
                epoch.start_timestamp,
                epoch.active_gateway_count,
                epoch.bump
            ),
            (90, 3000, 255)
        );
        assert_eq!(epoch.prescribed_observers, [ARIO_CORE_PROGRAM_ID]);
        assert_eq!(epoch.prescribed_observer_gateways, [ARIO_GAR_PROGRAM_ID]);
        assert_eq!(epoch.prescribed_names, [[7; 32]]);
        let entropy = epoch.shared_entropy();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(entropy),
            "0vD_9nbRIPTDhoFenxzLmLpe5s1GKs7l46X7XOyapa4"
        );
        let names = ["e", "b", "bad name", "a", "a", "c", "d", ""].map(String::from);
        let names = prepare_arns_names(names.to_vec());
        assert_eq!(select_arns_names(&names, &entropy, 4), ["d", "b", "c", "e"]);
        assert_eq!(
            select_arns_names(&names, &entropy, 5),
            ["a", "b", "c", "d", "e"]
        );
        assert!(
            !epoch
                .observation_status(&ARIO_GAR_PROGRAM_ID, 149)
                .prescribed
        );
        data[124] = 10;
        data[6420..6452].copy_from_slice(ARIO_GAR_PROGRAM_ID.as_ref());
        data[9397] = 2;
        let epoch = EpochAccount::decode(&data)?;
        let status = epoch.observation_status(&ARIO_GAR_PROGRAM_ID, 149);
        assert!(status.prescribed && status.already_observed && status.window_open);
        assert_eq!(status.observer_idx, Some(9));
        assert!(
            !epoch
                .observation_status(&ARIO_CORE_PROGRAM_ID, 150)
                .window_open
        );
        assert!(
            !epoch
                .observation_status(&ARIO_CORE_PROGRAM_ID, 149)
                .already_observed
        );
        data[124] = 51;
        assert!(EpochAccount::decode(&data).is_err());
        data[124] = 1;
        check_rejections(data, EpochAccount::decode);
        Ok(())
    }

    #[test]
    fn observation_fields_and_report_id() -> Result<()> {
        let mut data = account(OBSERVATION, 469);
        data[8..16].copy_from_slice(&513_u64.to_le_bytes());
        data[16..48].copy_from_slice(ARIO_CORE_PROGRAM_ID.as_ref());
        data[48..423].fill(0xa5);
        data[423..425].copy_from_slice(&3000_u16.to_le_bytes());
        data[425..457].fill(255);
        data[457..465].copy_from_slice(&123456_i64.to_le_bytes());
        data[465] = 254;
        let observation = ObservationAccount::decode(&data)?;
        assert_eq!(observation.observer, ARIO_CORE_PROGRAM_ID);
        assert_eq!(observation.gateway_results, [0xa5; 375]);
        assert_eq!(
            (
                observation.epoch_index,
                observation.gateway_count,
                observation.submitted_at,
                observation.bump
            ),
            (513, 3000, 123456, 254)
        );
        assert_eq!(
            encode_report_tx_id(&URL_SAFE_NO_PAD.encode([255; 32]))?,
            observation.report_tx_id
        );
        assert_eq!(encode_report_tx_id("")?, [0; 32]);
        for invalid in [
            "A".repeat(42),
            "A".repeat(44),
            "+".repeat(43),
            "=".repeat(43),
        ] {
            assert!(encode_report_tx_id(&invalid).is_err());
        }
        check_rejections(data, ObservationAccount::decode);
        Ok(())
    }

    #[test]
    fn raw_registry_slots_and_ambiguous_or_reclaimed_joins() -> Result<()> {
        let mut data = account(REGISTRY, 168_056);
        data[40] = 3;
        for (i, start) in [1_i64, 2, 5].into_iter().enumerate() {
            let pos = 48 + i * 56;
            data[pos..pos + 32].fill(i as u8 + 1);
            data[pos + 40..pos + 48].copy_from_slice(&start.to_le_bytes());
            data[pos + 48] = i as u8;
        }
        let slots = decode_gateway_registry(&data)?;
        assert_eq!(
            (
                slots[1].slot_index,
                slots[1].status,
                slots[1].start_timestamp
            ),
            (1, 1, 2)
        );
        let resolved = resolve_observation_gateway_count(&slots, 2, 4, 20)?;
        assert_eq!(resolved.addresses.len(), 3);
        assert_eq!(
            resolved.addresses[1],
            Pubkey::new_from_array([2; 32]).to_string()
        );
        assert_eq!(resolved.gateway_count, 2);
        assert!(resolve_observation_gateway_count(&slots, 2, 5, 20).is_err());
        assert!(resolve_observation_gateway_count(&slots, 3, 4, 20).is_err());
        assert!(resolve_observation_gateway_count(&slots, 1, 4, 20).is_err());
        assert!(resolve_observation_gateway_count(&[], 0, 4, 20).is_ok());
        check_rejections(data, decode_gateway_registry);
        Ok(())
    }

    #[test]
    fn bitmap_uses_lsb_order_and_zeros_every_bit_past_frozen_count() -> Result<()> {
        let addresses: Vec<_> = (0..3000).map(|i| i.to_string()).collect();
        let failed = ["0", "7", "8", "10", "9999"].map(String::from);
        let bits = build_observation_bitmap(&addresses, &failed, 12)?;
        assert_eq!(&bits[..2], &[0x7e, 0x0a]);
        assert_eq!(&bits[2..], &[0; 373]);
        assert_eq!(build_observation_bitmap(&addresses, &[], 0)?, [0; 375]);
        assert_eq!(
            build_observation_bitmap(&addresses, &[], 3000)?,
            [0xff; 375]
        );
        assert_eq!(
            build_observation_bitmap(&addresses, &["2999".into()], 3000)?[374],
            0x7f
        );
        Ok(())
    }

    #[test]
    fn variable_gateway_fields_and_padding() -> Result<()> {
        let mut data = GATEWAY.to_vec();
        data.extend_from_slice(ARIO_CORE_PROGRAM_ID.as_ref());
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&4_u32.to_le_bytes());
        data.extend_from_slice(b"host");
        data.extend_from_slice(&443_u16.to_le_bytes());
        data.push(1);
        data.extend_from_slice(&[0; 8 + 16]);
        data.push(1);
        data.extend_from_slice(&1234_i64.to_le_bytes());
        data.push(1);
        data.extend_from_slice(&[0; 8 + 8 + 22 + 56 + 12]);
        data.extend_from_slice(&[1, 4, 0, 0]);
        data.extend_from_slice(&257_u32.to_le_bytes());
        data.push(0);
        data.extend_from_slice(ARIO_ANT_PROGRAM_ID.as_ref());
        data.extend_from_slice(&[0; 16]);
        data.extend_from_slice(&[255, 1, 1, 0]);
        data.resize(964, 0xab);
        let gateway = GatewayAccount::decode(&data)?;
        assert_eq!(gateway.operator, ARIO_CORE_PROGRAM_ID);
        assert_eq!(gateway.observer_address, ARIO_ANT_PROGRAM_ID);
        assert_eq!(gateway.fqdn, "host");
        assert_eq!(
            (
                gateway.status,
                gateway.start_timestamp,
                gateway.slot_index,
                gateway.bump
            ),
            (1, 1234, 257, 255)
        );
        assert!(GatewayAccount::decode(&data[1..]).is_err());
        let mut bad_disc = data.clone();
        bad_disc[0] ^= 1;
        assert!(GatewayAccount::decode(&bad_disc).is_err());
        let mut extended = data.clone();
        extended.resize(996, 0xcd);
        assert_eq!(GatewayAccount::decode(&extended)?.fqdn, "host");
        data[44..48].fill(255);
        assert!(GatewayAccount::decode(&data).is_err());
        Ok(())
    }

    #[test]
    fn arns_name_linkage_and_url_parser_semantics() -> Result<()> {
        for name in ["", "ab_cd", "-", "foo/bar", "example"] {
            assert!(is_valid_arns_hostname(name));
        }
        for name in [
            "xn--",
            "xn--g1h4420f",
            "xn--vuh",
            "xn--l-ogabv1d4hpmla7ou911y",
            "bad name",
            "[abc",
        ] {
            assert!(!is_valid_arns_hostname(name));
        }
        let program = &ARIO_ARNS_PROGRAM_ID;
        let hash = Sha256::digest(b"test").into();
        let (address, bump) = arns_record_pda(program, &hash)?;
        for purchase_type in [0, 1] {
            let mut data = ARNS_RECORD.to_vec();
            data.extend_from_slice(&hash);
            data.extend_from_slice(&[0; 64]);
            data.push(purchase_type);
            data.extend_from_slice(&[0; 8]);
            data.push(1 - purchase_type);
            if purchase_type == 0 {
                data.extend_from_slice(&[0; 8]);
            }
            data.extend_from_slice(&[0; 10]);
            data.push(bump);
            data.extend_from_slice(&4_u32.to_le_bytes());
            data.extend_from_slice(b"test");
            data.extend_from_slice(&[1, 0, 0]);
            assert_eq!(decode_arns_name(&data, program, &address)?, "test");
            assert!(decode_arns_name(&data, program, &Pubkey::default()).is_err());
            data[8] ^= 1;
            assert!(decode_arns_name(&data, program, &address).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn rpc_preserves_null_positions_and_batches_at_one_hundred() -> Result<()> {
        use axum::{Json, Router, routing::post};

        let app = Router::new().route(
            "/",
            post(|Json(request): Json<Value>| async move {
                assert_eq!(request["method"], "getMultipleAccounts");
                assert_eq!(
                    request["params"][1],
                    json!({"encoding":"base64","commitment":"confirmed"})
                );
                let keys = request["params"][0].as_array().unwrap();
                assert!(matches!(keys.len(), 100 | 1));
                let mut values = vec![Value::Null; keys.len()];
                values[0] =
                    json!({"owner":keys[0],"executable":false,"space":1,"data":["AQ==","base64"]});
                Json(json!({"jsonrpc":"2.0","id":1,"result":{"value":values}}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = Url::parse(&format!("http://{}/", listener.local_addr()?))?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = SolanaObserverClient::new(Client::new(), endpoint);
        let keys: Vec<_> = (0..=100).map(|n| Pubkey::new_from_array([n; 32])).collect();
        let result = client.get_multiple_accounts(&keys, "confirmed").await;
        server.abort();
        let accounts = result?;
        assert_eq!(accounts.len(), 101);
        assert_eq!(accounts[0].as_ref().unwrap().data, [1]);
        assert!(accounts[1..100].iter().all(Option::is_none));
        assert_eq!(accounts[100].as_ref().unwrap().owner, keys[100]);
        Ok(())
    }
}
