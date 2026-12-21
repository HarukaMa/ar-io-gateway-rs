//! Solana wire formats and deterministic account selection for the epoch cranker.
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
};

use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;

pub use super::solana::{
    ARIO_ANT_PROGRAM_ID, ARIO_ARNS_PROGRAM_ID, ARIO_CORE_PROGRAM_ID, ARIO_GAR_PROGRAM_ID,
    arns_record_pda, gateway_pda, name_registry_pda,
};
use super::{
    solana::{
        ARNS_RECORD, Fields, GATEWAY, epoch_pda, epoch_settings_pda, gateway_registry_pda,
        observation_pda, pda,
    },
    solana_submit::{AccountMeta, Instruction, address, encode_short_u16},
};

pub const ALT_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("AddressLookupTab1e1111111111111111111111111");
pub const TOKEN_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrankerProgramIds {
    pub core: Pubkey,
    pub gar: Pubkey,
    pub arns: Pubkey,
    pub ant: Pubkey,
}
impl Default for CrankerProgramIds {
    fn default() -> Self {
        Self {
            core: ARIO_CORE_PROGRAM_ID,
            gar: ARIO_GAR_PROGRAM_ID,
            arns: ARIO_ARNS_PROGRAM_ID,
            ant: ARIO_ANT_PROGRAM_ID,
        }
    }
}
impl CrankerProgramIds {
    pub fn from_env() -> Result<Self> {
        let mut ids = Self::default();
        for (name, id) in [
            ("ARIO_CORE_PROGRAM_ID", &mut ids.core),
            ("ARIO_GAR_PROGRAM_ID", &mut ids.gar),
            ("ARIO_ARNS_PROGRAM_ID", &mut ids.arns),
            ("ARIO_ANT_PROGRAM_ID", &mut ids.ant),
        ] {
            if let Some(value) = env::var_os(name).filter(|value| !value.is_empty()) {
                *id = value
                    .to_str()
                    .context("invalid program ID encoding")?
                    .parse()
                    .with_context(|| format!("invalid {name}"))?;
            }
        }
        Ok(ids)
    }
}

pub fn hash_name(name: &str) -> [u8; 32] {
    Sha256::digest(name.to_lowercase().as_bytes()).into()
}

pub fn gar_settings_pda(gar: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(gar, &[b"gar_settings"])
}

pub fn delegation_pda(gar: &Pubkey, operator: &Pubkey, delegator: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(gar, &[b"delegation", operator.as_ref(), delegator.as_ref()])
}

pub fn withdrawal_pda(gar: &Pubkey, owner: &Pubkey, withdrawal_id: u64) -> Result<(Pubkey, u8)> {
    pda(
        gar,
        &[b"withdrawal", owner.as_ref(), &withdrawal_id.to_le_bytes()],
    )
}

pub fn withdrawal_counter_pda(gar: &Pubkey, owner: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(gar, &[b"withdrawal_counter", owner.as_ref()])
}

pub fn epoch_rent_receipt_pda(gar: &Pubkey, epoch_index: u64) -> Result<(Pubkey, u8)> {
    pda(gar, &[b"epoch_rent_receipt", &epoch_index.to_le_bytes()])
}

pub fn arns_config_pda(arns: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(arns, &[b"arns_config"])
}

pub fn returned_name_pda(arns: &Pubkey, name_hash: &[u8; 32]) -> Result<(Pubkey, u8)> {
    pda(arns, &[b"returned_name", name_hash.as_ref()])
}

pub fn demand_factor_pda(arns: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(arns, &[b"demand_factor"])
}

pub fn primary_name_request_pda(core: &Pubkey, initiator: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(core, &[b"primary_name_request", initiator.as_ref()])
}

pub fn ario_config_pda(core: &Pubkey) -> Result<(Pubkey, u8)> {
    pda(core, &[b"ario_config"])
}

pub fn lookup_table_pda(authority: &Pubkey, recent_slot: u64) -> Result<(Pubkey, u8)> {
    pda(
        &ALT_PROGRAM_ID,
        &[authority.as_ref(), &recent_slot.to_le_bytes()],
    )
}

#[derive(Clone, Debug)]
pub struct AddressTableLookupInput {
    pub table_key: Pubkey,
    pub addresses: Vec<Pubkey>,
}

// Solana Kit sorts base58 addresses with the English lower-first collator.
// For the ASCII base58 alphabet this is a folded comparison, then case.
fn address_order(key: Pubkey) -> (String, std::cmp::Reverse<String>) {
    let text = key.to_string();
    (text.to_ascii_lowercase(), std::cmp::Reverse(text))
}

pub(super) fn compile_and_sign_v0_tx(
    signer: &SigningKey,
    recent_blockhash: [u8; 32],
    instructions: &[Instruction],
    lookup_tables: &[AddressTableLookupInput],
) -> Result<Vec<u8>> {
    let payer = address(signer);
    let programs: BTreeSet<_> = instructions.iter().map(|ix| ix.program_id).collect();
    let mut writable = BTreeMap::from([(payer, true)]);
    for ix in instructions {
        writable.entry(ix.program_id).or_insert(false);
        for meta in &ix.accounts {
            ensure!(
                !meta.is_signer || meta.pubkey == payer,
                "unexpected additional signer"
            );
            *writable.entry(meta.pubkey).or_default() |= meta.is_writable;
        }
    }
    ensure!(writable.len() <= 256, "too many transaction accounts");
    ensure!(
        programs.iter().all(|program| !writable[program]),
        "invoked program cannot be writable"
    );

    let mut tables = lookup_tables.iter().collect::<Vec<_>>();
    let mut locations = BTreeMap::new();
    for table in &tables {
        ensure!(
            table.addresses.len() <= 256,
            "oversized address lookup table"
        );
        for (index, &key) in table.addresses.iter().enumerate() {
            if key != payer && !programs.contains(&key) && writable.contains_key(&key) {
                locations
                    .entry(key)
                    .or_insert((table.table_key, index as u8));
            }
        }
    }
    tables.sort_by_cached_key(|table| address_order(table.table_key));
    ensure!(
        tables
            .windows(2)
            .all(|pair| pair[0].table_key != pair[1].table_key),
        "duplicate lookup table"
    );
    let mut keys: Vec<_> = writable.keys().copied().collect();
    keys.sort_by_cached_key(|&key| {
        let table = locations.get(&key).map(|&(table, _)| address_order(table));
        (
            key != payer,
            table.is_some(),
            !writable[&key],
            table,
            address_order(key),
        )
    });
    let static_keys = &keys[..keys.len() - locations.len()];
    let readonly = static_keys.iter().filter(|&key| !writable[key]).count();
    let mut message = vec![0x80, 1, 0, readonly.try_into()?];
    encode_short_u16(static_keys.len().try_into()?, &mut message);
    for key in static_keys {
        message.extend_from_slice(key.as_ref());
    }
    message.extend_from_slice(&recent_blockhash);
    let indices: BTreeMap<_, _> = keys
        .iter()
        .enumerate()
        .map(|(i, &key)| (key, i as u8))
        .collect();
    encode_short_u16(instructions.len().try_into()?, &mut message);
    for ix in instructions {
        message.push(indices[&ix.program_id]);
        encode_short_u16(ix.accounts.len().try_into()?, &mut message);
        message.extend(ix.accounts.iter().map(|meta| indices[&meta.pubkey]));
        encode_short_u16(ix.data.len().try_into()?, &mut message);
        message.extend_from_slice(&ix.data);
    }
    // Table indexes must follow the same address order as the loaded keys, not slot order.
    let mut lookups: BTreeMap<Pubkey, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    for key in &keys[static_keys.len()..] {
        let (table, index) = locations[key];
        let (write, read) = lookups.entry(table).or_default();
        if writable[key] {
            write.push(index)
        } else {
            read.push(index)
        }
    }
    encode_short_u16(lookups.len().try_into()?, &mut message);
    for table in tables {
        if let Some((write, read)) = lookups.get(&table.table_key) {
            message.extend_from_slice(table.table_key.as_ref());
            for indexes in [write, read] {
                encode_short_u16(indexes.len().try_into()?, &mut message);
                message.extend_from_slice(indexes);
            }
        }
    }
    ensure!(
        65 + message.len() <= 1232,
        "Solana transaction exceeds packet size"
    );
    let mut wire = Vec::with_capacity(65 + message.len());
    wire.push(1);
    wire.extend_from_slice(&signer.sign(&message).to_bytes());
    wire.extend_from_slice(&message);
    Ok(wire)
}

// The SDK uses the live registry prefix, including zero weights. A duplicate
// consumes a draw without removing its weight from the next round.
pub fn predict_prescribed_observers(
    hashchain: &[u8; 32],
    slots: &[(Pubkey, u64)],
    max_observers: u8,
) -> Vec<Pubkey> {
    let cap = slots.len().min(max_observers as usize);
    let total: u128 = slots.iter().map(|&(_, weight)| u128::from(weight)).sum();
    let mut selected = Vec::with_capacity(cap);
    if total == 0 {
        return selected;
    }
    let mut hash = Sha256::digest(hashchain);
    for _ in 0..cap * 10 {
        let draw = u128::from_le_bytes(hash[..16].try_into().unwrap()) % total;
        let mut cumulative = 0u128;
        for &(operator, weight) in slots {
            cumulative += u128::from(weight);
            if cumulative > draw {
                if !selected.contains(&operator) {
                    selected.push(operator);
                }
                break;
            }
        }
        if selected.len() == cap {
            break;
        }
        hash = Sha256::digest(hash);
    }
    selected
}

pub fn predicted_gateway_pdas(
    gar: &Pubkey,
    epoch: &[u8],
    registry: &[u8],
    max_observers: u8,
) -> Result<Vec<Pubkey>> {
    let epoch_account = super::solana::EpochAccount::decode(epoch)?;
    let hashchain = epoch[80..112].try_into().unwrap();
    let slots = super::solana::decode_gateway_registry(registry)?
        .into_iter()
        .take(epoch_account.active_gateway_count as usize)
        .zip(registry[48..].chunks_exact(56))
        .map(|(slot, data)| {
            (
                slot.operator,
                u64::from_le_bytes(data[32..40].try_into().unwrap()),
            )
        })
        .collect::<Vec<_>>();
    predict_prescribed_observers(hashchain, &slots, max_observers)
        .iter()
        .map(|operator| Ok(gateway_pda(gar, operator)?.0))
        .collect()
}

impl Fields<'_> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn key(&mut self) -> Result<Pubkey> {
        Ok(Pubkey::new_from_array(self.array()?))
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.array()?))
    }
    fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(self.array()?))
    }
    fn optional_i64(&mut self) -> Result<Option<i64>> {
        self.flag()?.then(|| self.i64()).transpose()
    }
    fn u64_array<const N: usize>(&mut self) -> Result<[u64; N]> {
        let mut values = [0; N];
        for v in &mut values {
            *v = self.u64()?;
        }
        Ok(values)
    }
    fn variant(&mut self, max: u8) -> Result<u8> {
        let value = self.byte()?;
        ensure!(value <= max, "invalid Solana enum variant");
        Ok(value)
    }
}

fn account(bytes: &[u8], discriminator: [u8; 8]) -> Result<Fields<'_>> {
    ensure!(
        bytes.starts_with(&discriminator),
        "invalid Solana account discriminator"
    );
    Ok(Fields { bytes, cursor: 8 })
}

#[derive(Clone, Debug)]
pub struct GarSettings {
    pub authority: Pubkey,
    pub mint: Pubkey,
    pub min_operator_stake: u64,
    pub min_delegate_stake: u64,
    pub withdrawal_period: i64,
    pub max_expedited_withdrawal_penalty: u64,
    pub min_expedited_withdrawal_penalty: u64,
    pub min_expedited_withdrawal_amount: u64,
    pub max_delegates_per_gateway: u32,
    pub migration_active: bool,
    pub migration_authority: Pubkey,
    pub stake_token_account: Pubkey,
    pub protocol_token_account: Pubkey,
    pub arns_program_id: Pubkey,
    pub total_staked: u64,
    pub total_delegated: u64,
    pub total_withdrawn: u64,
    pub bump: u8,
    pub version: [u8; 3],
}
impl GarSettings {
    pub const DISCRIMINATOR: [u8; 8] = [223, 159, 76, 121, 116, 231, 84, 148];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            authority: f.key()?,
            mint: f.key()?,
            min_operator_stake: f.u64()?,
            min_delegate_stake: f.u64()?,
            withdrawal_period: f.i64()?,
            max_expedited_withdrawal_penalty: f.u64()?,
            min_expedited_withdrawal_penalty: f.u64()?,
            min_expedited_withdrawal_amount: f.u64()?,
            max_delegates_per_gateway: f.u32()?,
            migration_active: f.flag()?,
            migration_authority: f.key()?,
            stake_token_account: f.key()?,
            protocol_token_account: f.key()?,
            arns_program_id: f.key()?,
            total_staked: f.u64()?,
            total_delegated: f.u64()?,
            total_withdrawn: f.u64()?,
            bump: f.byte()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Gateway {
    pub operator: Pubkey,
    pub label: String,
    pub fqdn: String,
    pub port: u16,
    pub protocol: u8,
    pub properties: String,
    pub note: String,
    pub operator_stake: u64,
    pub total_delegated_stake: u64,
    pub status: u8,
    pub start_timestamp: i64,
    pub leave_timestamp: Option<i64>,
    pub leave_epoch_duration: i64,
    pub passed_epochs: u32,
    pub failed_epochs: u32,
    pub total_epochs: u32,
    pub prescribed_epochs: u32,
    pub observed_epochs: u32,
    pub failed_consecutive: u8,
    pub passed_consecutive: u8,
    pub weights: [u64; 7],
    pub allow_delegated_staking: bool,
    pub delegate_reward_share_ratio: u16,
    pub min_delegation_amount: u64,
    pub allowlist_enabled: bool,
    pub pending_delegate_reward_share_ratio: Option<u16>,
    pub delegation_disabled_at: Option<i64>,
    pub registry_index: u32,
    pub registry_reserved: u8,
    pub observer_address: Pubkey,
    pub cumulative_reward_per_token: u128,
    pub bump: u8,
    pub version: [u8; 3],
    pub operations_address: Pubkey,
}
impl Gateway {
    pub const DISCRIMINATOR: [u8; 8] = GATEWAY;
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            operator: f.key()?,
            label: f.string(64)?.to_owned(),
            fqdn: f.string(128)?.to_owned(),
            port: f.u16()?,
            protocol: f.variant(1)?,
            properties: f.string(256)?.to_owned(),
            note: f.string(256)?.to_owned(),
            operator_stake: f.u64()?,
            total_delegated_stake: f.u64()?,
            status: f.variant(2)?,
            start_timestamp: f.i64()?,
            leave_timestamp: f.optional_i64()?,
            leave_epoch_duration: f.i64()?,
            passed_epochs: f.u32()?,
            failed_epochs: f.u32()?,
            total_epochs: f.u32()?,
            prescribed_epochs: f.u32()?,
            observed_epochs: f.u32()?,
            failed_consecutive: f.byte()?,
            passed_consecutive: f.byte()?,
            weights: f.u64_array()?,
            allow_delegated_staking: f.flag()?,
            delegate_reward_share_ratio: f.u16()?,
            min_delegation_amount: f.u64()?,
            allowlist_enabled: f.flag()?,
            pending_delegate_reward_share_ratio: f.flag()?.then(|| f.u16()).transpose()?,
            delegation_disabled_at: f.optional_i64()?,
            registry_index: f.u32()?,
            registry_reserved: f.byte()?,
            observer_address: f.key()?,
            cumulative_reward_per_token: f.u128()?,
            bump: f.byte()?,
            version: f.array()?,
            operations_address: f.key()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Delegation {
    pub gateway: Pubkey,
    pub delegator: Pubkey,
    pub amount: u64,
    pub start_timestamp: i64,
    pub reward_debt: u128,
    pub bump: u8,
    pub version: [u8; 3],
}
impl Delegation {
    pub const DISCRIMINATOR: [u8; 8] = [237, 90, 140, 159, 124, 255, 243, 80];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            gateway: f.key()?,
            delegator: f.key()?,
            amount: f.u64()?,
            start_timestamp: f.i64()?,
            reward_debt: f.u128()?,
            bump: f.byte()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Withdrawal {
    pub owner: Pubkey,
    pub withdrawal_id: u64,
    pub gateway: Pubkey,
    pub amount: u64,
    pub created_at: i64,
    pub available_at: i64,
    pub is_delegate: bool,
    pub is_exit_vault: bool,
    pub is_protected: bool,
    pub bump: u8,
    pub version: [u8; 3],
}
impl Withdrawal {
    pub const DISCRIMINATOR: [u8; 8] = [10, 45, 211, 182, 129, 235, 90, 82];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            owner: f.key()?,
            withdrawal_id: f.u64()?,
            gateway: f.key()?,
            amount: f.u64()?,
            created_at: f.i64()?,
            available_at: f.i64()?,
            is_delegate: f.flag()?,
            is_exit_vault: f.flag()?,
            is_protected: f.flag()?,
            bump: f.byte()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct WithdrawalCounter {
    pub owner: Pubkey,
    pub next_id: u64,
    pub bump: u8,
    pub version: [u8; 3],
}
impl WithdrawalCounter {
    pub const DISCRIMINATOR: [u8; 8] = [88, 191, 76, 38, 84, 93, 61, 114];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            owner: f.key()?,
            next_id: f.u64()?,
            bump: f.byte()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct EpochRentReceipt {
    pub creator: Pubkey,
    pub bump: u8,
    pub version: [u8; 3],
}
impl EpochRentReceipt {
    pub const DISCRIMINATOR: [u8; 8] = [35, 130, 97, 48, 151, 177, 143, 134];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            creator: f.key()?,
            bump: f.byte()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ArnsConfig {
    pub authority: Pubkey,
    pub mint: Pubkey,
    pub treasury: Pubkey,
    pub grace_period_seconds: i64,
    pub return_auction_duration_seconds: i64,
    pub max_lease_length_years: u8,
    pub total_names_registered: u64,
    pub next_records_prune_timestamp: i64,
    pub next_returned_names_prune_timestamp: i64,
    pub migration_active: bool,
    pub migration_authority: Pubkey,
    pub bump: u8,
    pub version: [u8; 3],
}
impl ArnsConfig {
    pub const DISCRIMINATOR: [u8; 8] = [117, 20, 158, 16, 49, 85, 82, 24];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            authority: f.key()?,
            mint: f.key()?,
            treasury: f.key()?,
            grace_period_seconds: f.i64()?,
            return_auction_duration_seconds: f.i64()?,
            max_lease_length_years: f.byte()?,
            total_names_registered: f.u64()?,
            next_records_prune_timestamp: f.i64()?,
            next_returned_names_prune_timestamp: f.i64()?,
            migration_active: f.flag()?,
            migration_authority: f.key()?,
            bump: f.byte()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ArnsRecord {
    pub name_hash: [u8; 32],
    pub owner: Pubkey,
    pub ant: Pubkey,
    pub purchase_type: u8,
    pub start_timestamp: i64,
    pub end_timestamp: Option<i64>,
    pub undername_limit: u16,
    pub purchase_price: u64,
    pub bump: u8,
    pub name: String,
    pub version: [u8; 3],
}
impl ArnsRecord {
    pub const DISCRIMINATOR: [u8; 8] = ARNS_RECORD;
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            name_hash: f.array()?,
            owner: f.key()?,
            ant: f.key()?,
            purchase_type: f.variant(1)?,
            start_timestamp: f.i64()?,
            end_timestamp: f.optional_i64()?,
            undername_limit: f.u16()?,
            purchase_price: f.u64()?,
            bump: f.byte()?,
            name: f.string(51)?.to_owned(),
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ReturnedName {
    pub name: String,
    pub name_hash: [u8; 32],
    pub initiator: Pubkey,
    pub returned_at: i64,
    pub bump: u8,
    pub version: [u8; 3],
}
impl ReturnedName {
    pub const DISCRIMINATOR: [u8; 8] = [157, 38, 124, 204, 2, 75, 43, 137];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            name: f.string(51)?.to_owned(),
            name_hash: f.array()?,
            initiator: f.key()?,
            returned_at: f.i64()?,
            bump: f.byte()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct DemandFactor {
    pub current_demand_factor: u64,
    pub current_period: u64,
    pub purchases_this_period: u64,
    pub revenue_this_period: u64,
    pub consecutive_periods_with_min_demand_factor: u32,
    pub trailing_period_purchases: [u64; 7],
    pub trailing_period_revenues: [u64; 7],
    pub fees: [u64; 51],
    pub period_zero_start_timestamp: i64,
    pub criteria: u8,
    pub bump: u8,
    pub version: [u8; 3],
}
impl DemandFactor {
    pub const DISCRIMINATOR: [u8; 8] = [226, 51, 45, 31, 77, 112, 230, 90];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            current_demand_factor: f.u64()?,
            current_period: f.u64()?,
            purchases_this_period: f.u64()?,
            revenue_this_period: f.u64()?,
            consecutive_periods_with_min_demand_factor: f.u32()?,
            trailing_period_purchases: f.u64_array()?,
            trailing_period_revenues: f.u64_array()?,
            fees: f.u64_array()?,
            period_zero_start_timestamp: f.i64()?,
            criteria: f.byte()?,
            bump: f.byte()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct PrimaryNameRequest {
    pub initiator: Pubkey,
    pub name: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub bump: u8,
    pub version: [u8; 3],
}
impl PrimaryNameRequest {
    pub const DISCRIMINATOR: [u8; 8] = [199, 7, 179, 156, 66, 168, 160, 89];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            initiator: f.key()?,
            name: f.string(63)?.to_owned(),
            created_at: f.i64()?,
            expires_at: f.i64()?,
            bump: f.byte()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ArioConfig {
    pub authority: Pubkey,
    pub mint: Pubkey,
    pub arns_program: Pubkey,
    pub treasury: Pubkey,
    pub total_supply: u64,
    pub protocol_balance: u64,
    pub circulating_supply: u64,
    pub locked_supply: u64,
    pub min_vault_duration: i64,
    pub max_vault_duration: i64,
    pub primary_name_request_expiry: i64,
    pub migration_active: bool,
    pub migration_authority: Pubkey,
    pub bump: u8,
    pub gar_program: Pubkey,
    pub version: [u8; 3],
}
impl ArioConfig {
    pub const DISCRIMINATOR: [u8; 8] = [85, 231, 121, 104, 110, 7, 123, 126];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        Ok(Self {
            authority: f.key()?,
            mint: f.key()?,
            arns_program: f.key()?,
            treasury: f.key()?,
            total_supply: f.u64()?,
            protocol_balance: f.u64()?,
            circulating_supply: f.u64()?,
            locked_supply: f.u64()?,
            min_vault_duration: f.i64()?,
            max_vault_duration: f.i64()?,
            primary_name_request_expiry: f.i64()?,
            migration_active: f.flag()?,
            migration_authority: f.key()?,
            bump: f.byte()?,
            gar_program: f.key()?,
            version: f.array()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct NameEntry {
    pub name_hash: [u8; 32],
    pub registry_index: u32,
}
#[derive(Clone, Debug)]
pub struct NameRegistry {
    pub authority: Pubkey,
    pub entries: Vec<NameEntry>,
}
impl NameRegistry {
    pub const DISCRIMINATOR: [u8; 8] = [169, 63, 83, 240, 198, 158, 53, 11];
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = account(bytes, Self::DISCRIMINATOR)?;
        let authority = f.key()?;
        let count = f.u32()? as usize;
        f.take(4)?;
        // Zero-copy registry: only the prefix is populated; expansion may leave a partial slot.
        ensure!(
            count <= (bytes.len() - 48) / 40,
            "invalid name registry count"
        );
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(NameEntry {
                name_hash: f.array()?,
                registry_index: f.u32()?,
            });
            f.take(4)?;
        }
        Ok(Self { authority, entries })
    }
}

#[derive(Clone, Debug)]
pub struct AddressLookupTable {
    pub deactivation_slot: u64,
    pub last_extended_slot: u64,
    pub last_extended_slot_start_index: u8,
    pub authority: Option<Pubkey>,
    pub addresses: Vec<Pubkey>,
}
impl AddressLookupTable {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut f = Fields { bytes, cursor: 0 };
        ensure!(f.u32()? == 1, "uninitialized address lookup table");
        let deactivation_slot = f.u64()?;
        let last_extended_slot = f.u64()?;
        let last_extended_slot_start_index = f.byte()?;
        let authority = f.flag()?.then(|| f.key()).transpose()?;
        let entries = bytes
            .get(56..)
            .context("truncated address lookup table header")?;
        ensure!(
            entries.len() % 32 == 0 && entries.len() <= 256 * 32,
            "invalid lookup table address list"
        );
        let addresses = entries
            .chunks_exact(32)
            .map(|bytes| Pubkey::new_from_array(bytes.try_into().unwrap()))
            .collect();
        Ok(Self {
            deactivation_slot,
            last_extended_slot,
            last_extended_slot_start_index,
            authority,
            addresses,
        })
    }
}

fn readonly(pubkey: Pubkey) -> AccountMeta {
    AccountMeta {
        pubkey,
        is_signer: false,
        is_writable: false,
    }
}
fn writable(pubkey: Pubkey) -> AccountMeta {
    AccountMeta {
        is_writable: true,
        ..readonly(pubkey)
    }
}
fn signer(pubkey: Pubkey, is_writable: bool) -> AccountMeta {
    AccountMeta {
        pubkey,
        is_writable,
        is_signer: true,
    }
}
fn instruction(program_id: Pubkey, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
    Instruction {
        program_id,
        accounts,
        data,
    }
}

pub(super) fn ix_create_lookup_table(payer: Pubkey, recent_slot: u64) -> Result<Instruction> {
    let (table, bump) = lookup_table_pda(&payer, recent_slot)?;
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&recent_slot.to_le_bytes());
    data.push(bump);
    Ok(instruction(
        ALT_PROGRAM_ID,
        vec![
            writable(table),
            readonly(payer),
            signer(payer, true),
            readonly(SYSTEM_PROGRAM_ID),
        ],
        data,
    ))
}
pub(super) fn ix_extend_lookup_table(
    payer: Pubkey,
    table: Pubkey,
    addresses: &[Pubkey],
) -> Result<Instruction> {
    ensure!(
        !addresses.is_empty() && addresses.len() <= 256,
        "invalid lookup table extension"
    );
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&(addresses.len() as u64).to_le_bytes());
    for key in addresses {
        data.extend_from_slice(key.as_ref());
    }
    Ok(instruction(
        ALT_PROGRAM_ID,
        vec![
            writable(table),
            signer(payer, false),
            signer(payer, true),
            readonly(SYSTEM_PROGRAM_ID),
        ],
        data,
    ))
}
pub(super) fn ix_deactivate_lookup_table(payer: Pubkey, table: Pubkey) -> Instruction {
    instruction(
        ALT_PROGRAM_ID,
        vec![writable(table), signer(payer, false)],
        3u32.to_le_bytes().to_vec(),
    )
}
pub(super) fn ix_close_lookup_table(payer: Pubkey, table: Pubkey) -> Instruction {
    instruction(
        ALT_PROGRAM_ID,
        vec![writable(table), signer(payer, false), writable(payer)],
        4u32.to_le_bytes().to_vec(),
    )
}

// Registry holes are represented by the GAR program itself, never writable.
fn gateway_metas(gar: Pubkey, gateways: &[Pubkey]) -> impl Iterator<Item = AccountMeta> + '_ {
    gateways.iter().map(move |&key| {
        if key == gar {
            readonly(key)
        } else {
            writable(key)
        }
    })
}

pub(super) fn ix_create_epoch(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    epoch_index: u64,
    protocol_token_account: Pubkey,
) -> Result<Instruction> {
    let mut accounts = vec![
        writable(epoch_settings_pda(&ids.gar)?.0),
        writable(epoch_pda(&ids.gar, epoch_index)?.0),
        readonly(gateway_registry_pda(&ids.gar)?.0),
        readonly(gar_settings_pda(&ids.gar)?.0),
        readonly(protocol_token_account),
        signer(payer, true),
        readonly(SYSTEM_PROGRAM_ID),
    ];
    accounts.push(writable(epoch_rent_receipt_pda(&ids.gar, epoch_index)?.0));
    if epoch_index > 0 {
        accounts.push(readonly(epoch_pda(&ids.gar, epoch_index - 1)?.0));
    }
    Ok(instruction(
        ids.gar,
        accounts,
        vec![115, 111, 36, 230, 59, 145, 168, 27],
    ))
}

pub(super) fn ix_tally_weights(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    epoch_index: u64,
    gateways: &[Pubkey],
) -> Result<Instruction> {
    let mut accounts = vec![
        readonly(gar_settings_pda(&ids.gar)?.0),
        readonly(epoch_settings_pda(&ids.gar)?.0),
        writable(epoch_pda(&ids.gar, epoch_index)?.0),
        writable(gateway_registry_pda(&ids.gar)?.0),
        signer(payer, false),
    ];
    accounts.extend(gateway_metas(ids.gar, gateways));
    let mut data = vec![43, 198, 1, 60, 140, 96, 223, 227];
    data.extend_from_slice(&epoch_index.to_le_bytes());
    Ok(instruction(ids.gar, accounts, data))
}

pub(super) fn ix_prescribe_epoch(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    epoch_index: u64,
    gateways: &[Pubkey],
    name_registry: Option<Pubkey>,
) -> Result<Instruction> {
    let mut accounts = vec![
        readonly(gar_settings_pda(&ids.gar)?.0),
        readonly(epoch_settings_pda(&ids.gar)?.0),
        writable(epoch_pda(&ids.gar, epoch_index)?.0),
        readonly(gateway_registry_pda(&ids.gar)?.0),
        signer(payer, false),
    ];
    accounts.extend(gateways.iter().copied().map(readonly));
    accounts.extend(name_registry.map(readonly));
    let mut data = vec![101, 230, 158, 57, 216, 210, 127, 61];
    data.extend_from_slice(&epoch_index.to_le_bytes());
    Ok(instruction(ids.gar, accounts, data))
}

pub(super) fn ix_distribute_epoch(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    epoch_index: u64,
    settings: &GarSettings,
    gateways: &[Pubkey],
) -> Result<Instruction> {
    let mut accounts = vec![
        readonly(epoch_settings_pda(&ids.gar)?.0),
        writable(epoch_pda(&ids.gar, epoch_index)?.0),
        readonly(gateway_registry_pda(&ids.gar)?.0),
        writable(gar_settings_pda(&ids.gar)?.0),
        writable(settings.protocol_token_account),
        writable(settings.stake_token_account),
        readonly(ario_config_pda(&ids.core)?.0),
        readonly(ids.core),
        signer(payer, false),
        readonly(TOKEN_PROGRAM_ID),
    ];
    accounts.extend(gateway_metas(ids.gar, gateways));
    let mut data = vec![240, 137, 247, 4, 136, 95, 63, 68];
    data.extend_from_slice(&epoch_index.to_le_bytes());
    Ok(instruction(ids.gar, accounts, data))
}

pub(super) fn ix_close_epoch(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    epoch_index: u64,
    has_rent_receipt: bool,
    receipt_creator: Option<Pubkey>,
) -> Result<Instruction> {
    let mut accounts = vec![
        readonly(epoch_settings_pda(&ids.gar)?.0),
        writable(epoch_pda(&ids.gar, epoch_index)?.0),
        signer(payer, true),
    ];
    if has_rent_receipt {
        let creator = receipt_creator.context("missing epoch rent receipt")?;
        accounts.push(writable(epoch_rent_receipt_pda(&ids.gar, epoch_index)?.0));
        accounts.push(writable(creator));
    }
    let mut data = vec![13, 87, 7, 133, 109, 14, 83, 25];
    data.extend_from_slice(&epoch_index.to_le_bytes());
    Ok(instruction(ids.gar, accounts, data))
}

pub(super) fn ix_close_observation(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    epoch_index: u64,
    observer: Pubkey,
) -> Result<Instruction> {
    let accounts = vec![
        writable(epoch_pda(&ids.gar, epoch_index)?.0),
        writable(observation_pda(&ids.gar, epoch_index, &observer)?.0),
        writable(observer),
        signer(payer, true),
    ];

    let mut data = vec![42, 230, 137, 37, 111, 148, 248, 98];
    data.extend_from_slice(&epoch_index.to_le_bytes());
    Ok(instruction(ids.gar, accounts, data))
}

pub(super) fn ix_close_empty_delegation(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    operator: Pubkey,
    delegator: Pubkey,
) -> Result<Instruction> {
    let accounts = vec![
        writable(gateway_pda(&ids.gar, &operator)?.0),
        writable(delegation_pda(&ids.gar, &operator, &delegator)?.0),
        writable(delegator),
        signer(payer, false),
    ];

    Ok(instruction(
        ids.gar,
        accounts,
        vec![18, 196, 231, 96, 235, 211, 119, 213],
    ))
}

pub(super) fn ix_close_drained_withdrawal(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    owner: Pubkey,
    withdrawal_id: u64,
) -> Result<Instruction> {
    let accounts = vec![
        writable(withdrawal_pda(&ids.gar, &owner, withdrawal_id)?.0),
        writable(owner),
        signer(payer, false),
    ];

    Ok(instruction(
        ids.gar,
        accounts,
        vec![130, 18, 166, 197, 50, 21, 112, 107],
    ))
}

pub(super) fn ix_compound_delegation_rewards(
    ids: &CrankerProgramIds,
    operator: Pubkey,
    delegator: Pubkey,
) -> Result<Instruction> {
    let accounts = vec![
        writable(gateway_pda(&ids.gar, &operator)?.0),
        writable(delegation_pda(&ids.gar, &operator, &delegator)?.0),
        readonly(delegator),
        writable(gar_settings_pda(&ids.gar)?.0),
    ];

    Ok(instruction(
        ids.gar,
        accounts,
        vec![167, 223, 202, 114, 3, 228, 117, 202],
    ))
}

pub(super) fn ix_finalize_gone(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    operator: Pubkey,
    swapped_operator: Option<Pubkey>,
    current_epoch_index: u64,
) -> Result<Instruction> {
    let mut accounts = vec![
        writable(gateway_pda(&ids.gar, &operator)?.0),
        writable(gateway_registry_pda(&ids.gar)?.0),
        readonly(epoch_settings_pda(&ids.gar)?.0),
        signer(payer, true),
    ];
    if let Some(swapped) = swapped_operator {
        accounts.push(writable(gateway_pda(&ids.gar, &swapped)?.0));
    }
    if current_epoch_index > 0 {
        accounts.push(readonly(epoch_pda(&ids.gar, current_epoch_index - 1)?.0));
    }
    Ok(instruction(
        ids.gar,
        accounts,
        vec![119, 118, 254, 204, 248, 64, 134, 228],
    ))
}

pub(super) fn ix_claim_delegate_from_leaving_gateway(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    operator: Pubkey,
    delegator: Pubkey,
    next_id: u64,
) -> Result<Instruction> {
    claim_delegate(
        ids,
        payer,
        operator,
        delegator,
        next_id,
        [121, 92, 195, 176, 102, 220, 213, 228],
    )
}

pub(super) fn ix_claim_delegate_from_disabled_gateway(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    operator: Pubkey,
    delegator: Pubkey,
    next_id: u64,
) -> Result<Instruction> {
    claim_delegate(
        ids,
        payer,
        operator,
        delegator,
        next_id,
        [214, 44, 247, 35, 223, 86, 122, 57],
    )
}

fn claim_delegate(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    operator: Pubkey,
    delegator: Pubkey,
    next_id: u64,
    discriminator: [u8; 8],
) -> Result<Instruction> {
    let accounts = vec![
        writable(gar_settings_pda(&ids.gar)?.0),
        writable(gateway_pda(&ids.gar, &operator)?.0),
        writable(delegation_pda(&ids.gar, &operator, &delegator)?.0),
        writable(withdrawal_counter_pda(&ids.gar, &delegator)?.0),
        writable(withdrawal_pda(&ids.gar, &delegator, next_id)?.0),
        readonly(delegator),
        signer(payer, true),
        readonly(SYSTEM_PROGRAM_ID),
    ];

    Ok(instruction(ids.gar, accounts, discriminator.to_vec()))
}

pub(super) fn ix_prune_gateway(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    operator: Pubkey,
    next_id: u64,
    settings: &GarSettings,
) -> Result<Instruction> {
    let accounts = vec![
        writable(gar_settings_pda(&ids.gar)?.0),
        readonly(epoch_settings_pda(&ids.gar)?.0),
        writable(gateway_registry_pda(&ids.gar)?.0),
        writable(gateway_pda(&ids.gar, &operator)?.0),
        writable(withdrawal_counter_pda(&ids.gar, &operator)?.0),
        writable(withdrawal_pda(&ids.gar, &operator, next_id)?.0),
        writable(
            withdrawal_pda(
                &ids.gar,
                &operator,
                next_id.checked_add(1).context("withdrawal ID overflow")?,
            )?
            .0,
        ),
        writable(settings.stake_token_account),
        writable(settings.protocol_token_account),
        signer(payer, true),
        readonly(TOKEN_PROGRAM_ID),
        readonly(SYSTEM_PROGRAM_ID),
    ];

    Ok(instruction(
        ids.gar,
        accounts,
        vec![186, 178, 172, 171, 248, 52, 241, 14],
    ))
}

pub(super) fn ix_update_demand_factor(
    ids: &CrankerProgramIds,
    payer: Pubkey,
) -> Result<Instruction> {
    let accounts = vec![
        writable(demand_factor_pda(&ids.arns)?.0),
        signer(payer, true),
    ];

    Ok(instruction(
        ids.arns,
        accounts,
        vec![160, 120, 131, 129, 73, 229, 47, 216],
    ))
}

pub(super) fn ix_prune_expired_names(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    max_names: u8,
    records: &[Pubkey],
) -> Result<Instruction> {
    let mut accounts = vec![
        writable(arns_config_pda(&ids.arns)?.0),
        writable(name_registry_pda(&ids.arns)?.0),
        signer(payer, true),
        readonly(SYSTEM_PROGRAM_ID),
    ];
    accounts.extend(records.iter().copied().map(writable));
    let mut data = vec![172, 183, 83, 238, 159, 56, 73, 201];
    data.push(max_names);
    Ok(instruction(ids.arns, accounts, data))
}

pub(super) fn ix_prune_returned_names(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    max_names: u8,
    records: &[Pubkey],
) -> Result<Instruction> {
    let mut accounts = vec![
        writable(arns_config_pda(&ids.arns)?.0),
        signer(payer, true),
        readonly(SYSTEM_PROGRAM_ID),
    ];
    accounts.extend(records.iter().copied().map(writable));
    let mut data = vec![129, 95, 39, 212, 76, 29, 182, 165];
    data.push(max_names);
    Ok(instruction(ids.arns, accounts, data))
}

pub(super) fn ix_prune_name_to_returned(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    name: &str,
) -> Result<Instruction> {
    let hash = hash_name(name);
    let accounts = vec![
        writable(arns_config_pda(&ids.arns)?.0),
        writable(arns_record_pda(&ids.arns, &hash)?.0),
        writable(returned_name_pda(&ids.arns, &hash)?.0),
        writable(name_registry_pda(&ids.arns)?.0),
        signer(payer, true),
        readonly(SYSTEM_PROGRAM_ID),
    ];

    Ok(instruction(
        ids.arns,
        accounts,
        vec![151, 47, 29, 200, 145, 36, 88, 165],
    ))
}

pub(super) fn ix_migrate_arns_record(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    name: &str,
) -> Result<Instruction> {
    let accounts = vec![
        writable(arns_record_pda(&ids.arns, &hash_name(name))?.0),
        signer(payer, true),
        readonly(SYSTEM_PROGRAM_ID),
    ];

    Ok(instruction(
        ids.arns,
        accounts,
        vec![100, 106, 173, 62, 184, 73, 11, 26],
    ))
}

pub(super) fn ix_close_expired_request(
    ids: &CrankerProgramIds,
    payer: Pubkey,
    initiator: Pubkey,
) -> Result<Instruction> {
    let accounts = vec![
        writable(primary_name_request_pda(&ids.core, &initiator)?.0),
        writable(initiator),
        signer(payer, true),
    ];

    Ok(instruction(
        ids.core,
        accounts,
        vec![126, 93, 206, 30, 23, 66, 51, 147],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    fn key(n: u8) -> Pubkey {
        Pubkey::new_from_array([n; 32])
    }

    #[test]
    fn sdk_pdas_and_bumps() -> Result<()> {
        let ids = CrankerProgramIds::default();
        let name = hash_name("TeSt");
        for ((actual, bump), expected, expected_bump) in [
            (
                gar_settings_pda(&ids.gar)?,
                "7wphJhrg5rpoWNjRqKfyeMPV24e6qrJwfjGKwQasAf54",
                255,
            ),
            (
                gateway_pda(&ids.gar, &key(1))?,
                "vzb49pdxx4bP4SCWcdbyLNUnm62fJogYDm4S93u9Gku",
                254,
            ),
            (
                delegation_pda(&ids.gar, &key(1), &key(2))?,
                "G3SmLsNVNBHiRW1qo4aUroqzttMuthxvHbx1sHdjTY8u",
                255,
            ),
            (
                withdrawal_pda(&ids.gar, &key(1), 42)?,
                "BhX36ygxQtgrbvD3RJ5atHaUCcfaMVQtjt7ZUDY4trTq",
                254,
            ),
            (
                withdrawal_counter_pda(&ids.gar, &key(1))?,
                "2Qw4oRrXr2jaMLguZyCvsHutxjUCUUjotkWFoyvttq5x",
                254,
            ),
            (
                epoch_rent_receipt_pda(&ids.gar, 42)?,
                "6muzo2s9KpqDeSyWAYrMGkf2E3t1tzFnz6DFNFtdtN9z",
                254,
            ),
            (
                arns_config_pda(&ids.arns)?,
                "ENuQZZYp778k5cCAovtD4gS2JxHQ3jVd3fKmNmtcZqQ2",
                255,
            ),
            (
                name_registry_pda(&ids.arns)?,
                "N55cQyNRCgpCdFg8EGMdEmKY7gu1JujcfLaRMv4kVBK",
                255,
            ),
            (
                arns_record_pda(&ids.arns, &name)?,
                "6Dn8iTdyA1HEEu2QDHQZ1zpHzQeH2iuCNNmei53uGJKW",
                255,
            ),
            (
                returned_name_pda(&ids.arns, &name)?,
                "EqDTbM8nMVkaxvjBbXPh1Yp46qJZcCXnK37xwgMtAgD2",
                253,
            ),
            (
                demand_factor_pda(&ids.arns)?,
                "EYDvcx9edMP9Vj6snvTo8onHHPk8WAfGvYp3gamb4Hr2",
                255,
            ),
            (
                primary_name_request_pda(&ids.core, &key(1))?,
                "77573nJWW1wsLhYcAa4vBDK9NAfKx1bb4WuaQ9rHS2dZ",
                248,
            ),
            (
                ario_config_pda(&ids.core)?,
                "EdtCcYk9RAHyakTSBwtJit6SJcrrk9hj82sASekszLf5",
                254,
            ),
            (
                lookup_table_pda(&key(1), 42)?,
                "6Yo4cT3Qu4oUeFNU5KuuQAC1C2M98eUAEJGwgBGmJzcB",
                255,
            ),
        ] {
            assert_eq!(actual.to_string(), expected);
            assert_eq!(bump, expected_bump);
        }
        Ok(())
    }

    #[test]
    fn solana_kit_signed_v0_vectors() -> Result<()> {
        let signing_key = SigningKey::from_bytes(&[9; 32]);
        let ix = instruction(
            key(3),
            vec![
                readonly(key(8)),
                writable(key(4)),
                readonly(key(5)),
                writable(key(6)),
                readonly(key(7)),
                writable(key(5)),
                readonly(key(1)),
                writable(key(2)),
                readonly(key(11)),
                signer(address(&signing_key), false),
            ],
            vec![1, 2, 3],
        );
        let tables = [
            AddressTableLookupInput {
                table_key: key(13),
                addresses: vec![key(8), key(5), key(4), key(11)],
            },
            AddressTableLookupInput {
                table_key: key(12),
                addresses: vec![key(7), key(6), key(1)],
            },
        ];
        let compile = |tables: &[AddressTableLookupInput]| {
            compile_and_sign_v0_tx(&signing_key, [10; 32], std::slice::from_ref(&ix), tables)
        };
        assert_eq!(
            STANDARD.encode(compile(&[])?),
            concat!(
                "AUbgDPotG++hjYXCC0us3gKqw/fTvytfdYQRADpnz00gC5tC+3qKygSNOjgH3fbZeT/8ucXhLOW1",
                "mfUN318oKwaAAQAFCv0XJDhaoMdbZPt4zWAvodmR/ev3axPFjtcC6sg16fYYAgICAgICAgICAgIC",
                "AgICAgICAgICAgICAgICAgICAgIEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAUFBQUF",
                "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYG",
                "BgYBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD",
                "AwMDAwMDAwMDCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsHBwcHBwcHBwcHBwcHBwcH",
                "BwcHBwcHBwcHBwcHBwcHBwgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICgoKCgoKCgoK",
                "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoBBgoJAgMECAMFAQcAAwECAwA=",
            )
        );
        assert_eq!(
            STANDARD.encode(compile(&tables)?),
            concat!(
                "ARHpj1UEGbs/CgPMmmET0hXXS8qi2TdFQrpzs/EScTDVT3zTzXJsb71zqUg+fHjU2FMaFovNO083",
                "xQNY6lt6vQuAAQABA/0XJDhaoMdbZPt4zWAvodmR/ev3axPFjtcC6sg16fYYAgICAgICAgICAgIC",
                "AgICAgICAgICAgICAgICAgICAgIDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwoKCgoK",
                "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKAQIKCQQFAwcFBgEIAAMBAgMCDAwMDAwMDAwMDAwM",
                "DAwMDAwMDAwMDAwMDAwMDAwMDAwBAQICAA0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0N",
                "AgIBAgMA",
            )
        );
        let invalid = instruction(key(3), vec![signer(key(1), false)], vec![]);
        assert!(compile_and_sign_v0_tx(&signing_key, [10; 32], &[invalid], &[]).is_err());
        assert!(
            compile(&[AddressTableLookupInput {
                table_key: key(13),
                addresses: vec![key(1); 257]
            }])
            .is_err()
        );
        Ok(())
    }

    // Roles from @ar.io/solana-contracts 1.4.0 and @solana-program/address-lookup-table:
    // bit 0 = writable, bit 1 = signer. Include the SDK's ordered remaining accounts.
    fn check(ix: Instruction, program: Pubkey, data: &[u8], accounts: &[(Pubkey, u8)]) {
        assert_eq!(ix.program_id, program);
        assert_eq!(ix.data, data);
        let actual = ix
            .accounts
            .iter()
            .map(|m| {
                (
                    m.pubkey,
                    u8::from(m.is_writable) + 2 * u8::from(m.is_signer),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, accounts);
    }
    #[test]
    fn instruction_vectors() -> Result<()> {
        let ids = CrankerProgramIds::default();
        let payer = key(1);
        let operator = key(3);
        let delegator = key(4);
        let observer = key(5);
        let owner = key(6);
        let initiator = key(7);
        let table = lookup_table_pda(&payer, 42)?.0;
        let settings = gar_settings_pda(&ids.gar)?.0;
        let epoch_settings = epoch_settings_pda(&ids.gar)?.0;
        let epoch = epoch_pda(&ids.gar, 42)?.0;
        let previous = epoch_pda(&ids.gar, 41)?.0;
        let receipt = epoch_rent_receipt_pda(&ids.gar, 42)?.0;
        let registry = gateway_registry_pda(&ids.gar)?.0;
        let gateway = gateway_pda(&ids.gar, &operator)?.0;
        let delegation = delegation_pda(&ids.gar, &operator, &delegator)?.0;
        let observation = observation_pda(&ids.gar, 42, &observer)?.0;
        let ario_config = ario_config_pda(&ids.core)?.0;
        let config = arns_config_pda(&ids.arns)?.0;
        let name_registry = name_registry_pda(&ids.arns)?.0;
        let arns_record = arns_record_pda(&ids.arns, &hash_name("test"))?.0;
        let returned_name = returned_name_pda(&ids.arns, &hash_name("test"))?.0;
        let demand_factor = demand_factor_pda(&ids.arns)?.0;
        let request = primary_name_request_pda(&ids.core, &initiator)?.0;
        let mut raw = vec![0; 281];
        raw[..8].copy_from_slice(&GarSettings::DISCRIMINATOR);
        raw[157..189].fill(8);
        raw[189..221].fill(9);
        let gar = GarSettings::decode(&raw)?;
        let records = [key(10), key(11)];
        check(
            ix_create_epoch(&ids, payer, 42, key(9))?,
            ids.gar,
            &[115, 111, 36, 230, 59, 145, 168, 27],
            &[
                (epoch_settings, 1),
                (epoch, 1),
                (registry, 0),
                (settings, 0),
                (key(9), 0),
                (payer, 3),
                (SYSTEM_PROGRAM_ID, 0),
                (receipt, 1),
                (previous, 0),
            ],
        );
        check(
            ix_tally_weights(&ids, payer, 42, &[gateway, ids.gar])?,
            ids.gar,
            &[43, 198, 1, 60, 140, 96, 223, 227, 42, 0, 0, 0, 0, 0, 0, 0],
            &[
                (settings, 0),
                (epoch_settings, 0),
                (epoch, 1),
                (registry, 1),
                (payer, 2),
                (gateway, 1),
                (ids.gar, 0),
            ],
        );
        check(
            ix_prescribe_epoch(&ids, payer, 42, &[gateway], Some(name_registry))?,
            ids.gar,
            &[
                101, 230, 158, 57, 216, 210, 127, 61, 42, 0, 0, 0, 0, 0, 0, 0,
            ],
            &[
                (settings, 0),
                (epoch_settings, 0),
                (epoch, 1),
                (registry, 0),
                (payer, 2),
                (gateway, 0),
                (name_registry, 0),
            ],
        );
        check(
            ix_distribute_epoch(&ids, payer, 42, &gar, &[gateway, ids.gar])?,
            ids.gar,
            &[240, 137, 247, 4, 136, 95, 63, 68, 42, 0, 0, 0, 0, 0, 0, 0],
            &[
                (epoch_settings, 0),
                (epoch, 1),
                (registry, 0),
                (settings, 1),
                (key(9), 1),
                (key(8), 1),
                (ario_config, 0),
                (ids.core, 0),
                (payer, 2),
                (TOKEN_PROGRAM_ID, 0),
                (gateway, 1),
                (ids.gar, 0),
            ],
        );
        check(
            ix_close_epoch(&ids, payer, 42, true, Some(key(13)))?,
            ids.gar,
            &[13, 87, 7, 133, 109, 14, 83, 25, 42, 0, 0, 0, 0, 0, 0, 0],
            &[
                (epoch_settings, 0),
                (epoch, 1),
                (payer, 3),
                (receipt, 1),
                (key(13), 1),
            ],
        );
        check(
            ix_close_observation(&ids, payer, 42, observer)?,
            ids.gar,
            &[42, 230, 137, 37, 111, 148, 248, 98, 42, 0, 0, 0, 0, 0, 0, 0],
            &[(epoch, 1), (observation, 1), (observer, 1), (payer, 3)],
        );
        check(
            ix_close_empty_delegation(&ids, payer, operator, delegator)?,
            ids.gar,
            &[18, 196, 231, 96, 235, 211, 119, 213],
            &[(gateway, 1), (delegation, 1), (delegator, 1), (payer, 2)],
        );
        check(
            ix_close_drained_withdrawal(&ids, payer, owner, 42)?,
            ids.gar,
            &[130, 18, 166, 197, 50, 21, 112, 107],
            &[
                (withdrawal_pda(&ids.gar, &owner, 42)?.0, 1),
                (owner, 1),
                (payer, 2),
            ],
        );
        check(
            ix_compound_delegation_rewards(&ids, operator, delegator)?,
            ids.gar,
            &[167, 223, 202, 114, 3, 228, 117, 202],
            &[(gateway, 1), (delegation, 1), (delegator, 0), (settings, 1)],
        );
        check(
            ix_finalize_gone(&ids, payer, operator, Some(key(12)), 42)?,
            ids.gar,
            &[119, 118, 254, 204, 248, 64, 134, 228],
            &[
                (gateway, 1),
                (registry, 1),
                (epoch_settings, 0),
                (payer, 3),
                (gateway_pda(&ids.gar, &key(12))?.0, 1),
                (previous, 0),
            ],
        );
        check(
            ix_claim_delegate_from_leaving_gateway(&ids, payer, operator, delegator, 42)?,
            ids.gar,
            &[121, 92, 195, 176, 102, 220, 213, 228],
            &[
                (settings, 1),
                (gateway, 1),
                (delegation, 1),
                (withdrawal_counter_pda(&ids.gar, &delegator)?.0, 1),
                (withdrawal_pda(&ids.gar, &delegator, 42)?.0, 1),
                (delegator, 0),
                (payer, 3),
                (SYSTEM_PROGRAM_ID, 0),
            ],
        );
        check(
            ix_claim_delegate_from_disabled_gateway(&ids, payer, operator, delegator, 42)?,
            ids.gar,
            &[214, 44, 247, 35, 223, 86, 122, 57],
            &[
                (settings, 1),
                (gateway, 1),
                (delegation, 1),
                (withdrawal_counter_pda(&ids.gar, &delegator)?.0, 1),
                (withdrawal_pda(&ids.gar, &delegator, 42)?.0, 1),
                (delegator, 0),
                (payer, 3),
                (SYSTEM_PROGRAM_ID, 0),
            ],
        );
        check(
            ix_prune_gateway(&ids, payer, operator, 42, &gar)?,
            ids.gar,
            &[186, 178, 172, 171, 248, 52, 241, 14],
            &[
                (settings, 1),
                (epoch_settings, 0),
                (registry, 1),
                (gateway, 1),
                (withdrawal_counter_pda(&ids.gar, &operator)?.0, 1),
                (withdrawal_pda(&ids.gar, &operator, 42)?.0, 1),
                (withdrawal_pda(&ids.gar, &operator, 43)?.0, 1),
                (key(8), 1),
                (key(9), 1),
                (payer, 3),
                (TOKEN_PROGRAM_ID, 0),
                (SYSTEM_PROGRAM_ID, 0),
            ],
        );
        check(
            ix_update_demand_factor(&ids, payer)?,
            ids.arns,
            &[160, 120, 131, 129, 73, 229, 47, 216],
            &[(demand_factor, 1), (payer, 3)],
        );
        check(
            ix_prune_expired_names(&ids, payer, 3, &records)?,
            ids.arns,
            &[172, 183, 83, 238, 159, 56, 73, 201, 3],
            &[
                (config, 1),
                (name_registry, 1),
                (payer, 3),
                (SYSTEM_PROGRAM_ID, 0),
                (key(10), 1),
                (key(11), 1),
            ],
        );
        check(
            ix_prune_returned_names(&ids, payer, 3, &records)?,
            ids.arns,
            &[129, 95, 39, 212, 76, 29, 182, 165, 3],
            &[
                (config, 1),
                (payer, 3),
                (SYSTEM_PROGRAM_ID, 0),
                (key(10), 1),
                (key(11), 1),
            ],
        );
        check(
            ix_prune_name_to_returned(&ids, payer, "TeSt")?,
            ids.arns,
            &[151, 47, 29, 200, 145, 36, 88, 165],
            &[
                (config, 1),
                (arns_record, 1),
                (returned_name, 1),
                (name_registry, 1),
                (payer, 3),
                (SYSTEM_PROGRAM_ID, 0),
            ],
        );
        check(
            ix_migrate_arns_record(&ids, payer, "TeSt")?,
            ids.arns,
            &[100, 106, 173, 62, 184, 73, 11, 26],
            &[(arns_record, 1), (payer, 3), (SYSTEM_PROGRAM_ID, 0)],
        );
        check(
            ix_close_expired_request(&ids, payer, initiator)?,
            ids.core,
            &[126, 93, 206, 30, 23, 66, 51, 147],
            &[(request, 1), (initiator, 1), (payer, 3)],
        );
        check(
            ix_create_lookup_table(payer, 42)?,
            ALT_PROGRAM_ID,
            &[0, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 255],
            &[(table, 1), (payer, 0), (payer, 3), (SYSTEM_PROGRAM_ID, 0)],
        );
        check(
            ix_extend_lookup_table(payer, table, &[key(1), key(2)])?,
            ALT_PROGRAM_ID,
            &[
                &[2, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0][..],
                &[1; 32],
                &[2; 32],
            ]
            .concat(),
            &[(table, 1), (payer, 2), (payer, 3), (SYSTEM_PROGRAM_ID, 0)],
        );
        check(
            ix_deactivate_lookup_table(payer, table),
            ALT_PROGRAM_ID,
            &[3, 0, 0, 0],
            &[(table, 1), (payer, 2)],
        );
        check(
            ix_close_lookup_table(payer, table),
            ALT_PROGRAM_ID,
            &[4, 0, 0, 0],
            &[(table, 1), (payer, 2), (payer, 1)],
        );
        assert_eq!(ix_create_epoch(&ids, payer, 0, key(9))?.accounts.len(), 8);
        assert_eq!(
            ix_close_epoch(&ids, payer, 42, false, None)?.accounts.len(),
            3
        );
        assert!(ix_close_epoch(&ids, payer, 42, true, None).is_err());
        assert_eq!(
            ix_finalize_gone(&ids, payer, operator, None, 0)?
                .accounts
                .len(),
            4
        );
        assert_eq!(
            ix_prescribe_epoch(&ids, payer, 42, &[], None)?
                .accounts
                .len(),
            5
        );
        assert!(ix_prune_gateway(&ids, payer, operator, u64::MAX, &gar).is_err());
        Ok(())
    }

    #[test]
    fn borsh_variable_fields() -> Result<()> {
        // Encoded with the generated @ar.io/solana-contracts 1.4.0 account codecs.
        let gateway = STANDARD.decode(concat!(
            "0oSi/grgLVYBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQUAAABsb2NhbAoAAABndy5l",
            "eGFtcGxluwEBAgAAAHt9AQAAAHhkAAAAAAAAAE0AAAAAAAAAAfz/////////AXsAAAAAAAAAEA4A",
            "AAAAAAACAAAAAwAAAAUAAAABAAAAAAAAAAMAAQAAAAAAAAACAAAAAAAAAAMAAAAAAAAABAAAAAAA",
            "AAAFAAAAAAAAAAYAAAAAAAAABwAAAAAAAAABMgAUAAAAAAAAAAABSwAB5wMAAAAAAAAtAAAAAAIC",
            "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAAAAAAAAAAAAAAEAAAAAAPsBAQADAwMDAwMD",
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw==",
        ))?;
        let record = STANDARD.decode(concat!(
            "NZ4qfQeEaLwJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQEBAQEBAQEBAQEBAQEBAQEB",
            "AQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIACwAAAAAAAAAB",
            "FgAAAAAAAAAHAIQAAAAAAAAA+gQAAABUZVN0AQEA",
        ))?;
        let returned = STANDARD.decode(concat!(
            "nSZ8zAJLK4kEAAAAVGVTdAkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJAwMDAwMDAwMD",
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwPq//////////kBAQA=",
        ))?;
        let request = STANDARD.decode(concat!(
            "xweznEKooFkEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQAAABUZVN0CwAAAAAAAAA3",
            "AAAAAAAAAPgBAQA=",
        ))?;
        let g = Gateway::decode(&gateway)?;
        assert_eq!(g.fqdn, "gw.example");
        assert_eq!(g.total_delegated_stake, 77);
        assert_eq!(g.leave_timestamp, Some(123));
        assert_eq!(g.leave_epoch_duration, 3600);
        assert_eq!(g.failed_consecutive, 3);
        assert!(g.allow_delegated_staking);
        assert_eq!(g.pending_delegate_reward_share_ratio, Some(75));
        assert_eq!(g.delegation_disabled_at, Some(999));
        assert_eq!(g.registry_index, 45);
        assert_eq!(g.cumulative_reward_per_token, 1 << 80);
        assert_eq!(g.operations_address, key(3));
        assert!(Gateway::decode(&gateway[..gateway.len() - 1]).is_err());
        let r = ArnsRecord::decode(&record)?;
        assert_eq!(r.end_timestamp, Some(22));
        assert_eq!(r.name, "TeSt");
        assert_eq!(r.purchase_price, 132);
        let mut permanent = record.clone();
        permanent[104] = 1;
        permanent[113] = 0;
        permanent.drain(114..122);
        let r = ArnsRecord::decode(&permanent)?;
        assert_eq!(r.end_timestamp, None);
        assert_eq!(r.name, "TeSt");
        permanent[113] = 2;
        assert!(ArnsRecord::decode(&permanent).is_err());
        let r = ReturnedName::decode(&returned)?;
        assert_eq!(r.name, "TeSt");
        assert_eq!(r.initiator, key(3));
        assert_eq!(r.returned_at, -22);
        let r = PrimaryNameRequest::decode(&request)?;
        assert_eq!(r.initiator, key(4));
        assert_eq!(r.expires_at, 55);
        let mut invalid = request;
        invalid[40..44].fill(255);
        assert!(PrimaryNameRequest::decode(&invalid).is_err());
        Ok(())
    }

    fn fixture(name: &str, size: usize) -> Vec<u8> {
        let mut bytes = vec![0; size];
        bytes[..8].copy_from_slice(&Sha256::digest(format!("account:{name}"))[..8]);
        bytes
    }
    #[test]
    fn fixed_fields_and_discriminators() -> Result<()> {
        let mut bytes = fixture("GatewaySettings", 281);
        bytes[157..189].fill(1);
        bytes[189..221].fill(2);
        let settings = GarSettings::decode(&bytes)?;
        assert_eq!(settings.stake_token_account, key(1));
        assert_eq!(settings.protocol_token_account, key(2));
        let mut bytes = fixture("Delegation", 108);
        bytes[72] = 12;
        bytes[103] = 1;
        let d = Delegation::decode(&bytes)?;
        assert_eq!(d.amount, 12);
        assert_eq!(d.reward_debt, 1 << 120);
        let mut bytes = fixture("Withdrawal", 111);
        bytes[40] = 3;
        bytes[80] = 42;
        bytes[105] = 1;
        let w = Withdrawal::decode(&bytes)?;
        assert_eq!(w.withdrawal_id, 3);
        assert_eq!(w.amount, 42);
        assert!(w.is_exit_vault);
        bytes[105] = 2;
        assert!(Withdrawal::decode(&bytes).is_err());
        let mut bytes = fixture("WithdrawalCounter", 52);
        bytes[41] = 1;
        assert_eq!(WithdrawalCounter::decode(&bytes)?.next_id, 256);
        let mut bytes = fixture("EpochRentReceipt", 44);
        bytes[8..40].fill(5);
        assert_eq!(EpochRentReceipt::decode(&bytes)?.creator, key(5));
        let mut bytes = fixture("ArnsConfig", 182);
        bytes[104] = 10;
        bytes[112] = 21;
        bytes[129] = 32;
        let c = ArnsConfig::decode(&bytes)?;
        assert_eq!(c.grace_period_seconds, 10);
        assert_eq!(c.return_auction_duration_seconds, 21);
        assert_eq!(c.next_records_prune_timestamp, 32);
        let mut bytes = fixture("DemandFactor", 577);
        bytes[16] = 4;
        bytes[564..572].fill(255);
        let d = DemandFactor::decode(&bytes)?;
        assert_eq!(d.current_period, 4);
        assert_eq!(d.period_zero_start_timestamp, -1);
        bytes[0] ^= 1;
        assert!(DemandFactor::decode(&bytes).is_err());
        let mut bytes = fixture("ArioConfig", 261);
        bytes[226..258].fill(6);
        assert_eq!(ArioConfig::decode(&bytes)?.gar_program, key(6));
        let mut bytes = fixture("NameRegistry", 128);
        bytes[40] = 1;
        bytes[48..80].fill(7);
        let registry = NameRegistry::decode(&bytes)?;
        assert_eq!(registry.entries.len(), 1);
        assert_eq!(registry.entries[0].name_hash, [7; 32]);
        bytes[40] = 3;
        assert!(NameRegistry::decode(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn lookup_table_header_and_entries() -> Result<()> {
        let mut data = vec![0; 120];
        data[0] = 1;
        data[4..12].fill(255);
        data[12] = 42;
        data[20] = 1;
        data[21] = 1;
        data[22..54].fill(3);
        data[56..88].fill(4);
        data[88..120].fill(5);
        let table = AddressLookupTable::decode(&data)?;
        assert_eq!(table.authority, Some(key(3)));
        assert_eq!(table.last_extended_slot, 42);
        assert_eq!(table.deactivation_slot, u64::MAX);
        assert_eq!(table.addresses, [key(4), key(5)]);
        data[21] = 0;
        assert_eq!(AddressLookupTable::decode(&data)?.authority, None);
        assert!(AddressLookupTable::decode(&data[..119]).is_err());
        assert!(AddressLookupTable::decode(&data[..55]).is_err());
        data[0] = 0;
        assert!(AddressLookupTable::decode(&data).is_err());
        Ok(())
    }

    #[test]
    fn sdk_prescription_with_duplicate_hits_and_u128_total() -> Result<()> {
        let weights = [0u64, 1 << 63, 3u64.pow(40), 1 << 61, 1 << 62, 1];
        let slots = weights
            .iter()
            .enumerate()
            .map(|(i, &weight)| (key(i as u8), weight))
            .collect::<Vec<_>>();
        let expected = [key(2), key(3), key(1), key(4)];
        assert_eq!(predict_prescribed_observers(&[7; 32], &slots, 6), expected);
        assert_eq!(
            predict_prescribed_observers(&[7; 32], &slots, 2),
            expected[..2]
        );
        assert!(predict_prescribed_observers(&[7; 32], &slots[..1], 1).is_empty());
        assert!(predict_prescribed_observers(&[7; 32], &slots, 0).is_empty());
        let mut epoch = fixture("Epoch", 9408);
        epoch[80..112].fill(7);
        epoch[112] = 6;
        let mut registry = fixture("GatewayRegistry", 168056);
        registry[40] = 7;
        for (data, (operator, weight)) in registry[48..]
            .chunks_exact_mut(56)
            .zip(slots.into_iter().chain([(key(6), u64::MAX)]))
        {
            data[..32].copy_from_slice(operator.as_ref());
            data[32..40].copy_from_slice(&weight.to_le_bytes());
        }
        let gar = ARIO_GAR_PROGRAM_ID;
        assert_eq!(
            predicted_gateway_pdas(&gar, &epoch, &registry, 6)?,
            expected.map(|operator| gateway_pda(&gar, &operator).unwrap().0)
        );
        Ok(())
    }
}
