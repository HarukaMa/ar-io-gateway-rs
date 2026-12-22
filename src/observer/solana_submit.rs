use std::{
    env, fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use k256::elliptic_curve::zeroize::Zeroizing;
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use solana_pubkey::Pubkey;
use tokio::time::{sleep, timeout};

use super::{
    report::{ObserverReport, failed_gateway_summary_from_report},
    solana::{
        BITMAP_BYTES, SolanaObserverClient, build_observation_bitmap, encode_report_tx_id,
        epoch_pda, observation_pda, resolve_observation_gateway_count,
    },
};

const COMPUTE_BUDGET: Pubkey =
    Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");
const SAVE_OBSERVATIONS: [u8; 8] = [211, 24, 3, 224, 44, 64, 165, 119];
const MAX_UNITS: u32 = 1_000_000;
pub(super) const MIN_PRICE: u64 = 100;
pub(super) const MAX_PRICE: u64 = 2_000_000;

pub(super) fn priority_fee_from_slots(recent: &[Value], floor: u64) -> u64 {
    let mut fees: Vec<_> = recent
        .iter()
        .filter_map(|v| v["prioritizationFee"].as_u64())
        .filter(|fee| *fee > 0)
        .collect();
    fees.sort_unstable();
    fees.get(fees.len() * 3 / 4)
        .copied()
        .unwrap_or(floor)
        .clamp(floor, MAX_PRICE)
}

pub(super) fn address(key: &SigningKey) -> Pubkey {
    Pubkey::new_from_array(key.verifying_key().to_bytes())
}

fn checked_key(bytes: &[u8; 64], wallet: Option<Pubkey>) -> Result<SigningKey> {
    let key = SigningKey::from_keypair_bytes(bytes).context("invalid observer keypair")?;
    ensure!(
        wallet.is_none_or(|expected| address(&key) == expected),
        "observer keypair does not match wallet"
    );
    Ok(key)
}

pub(super) fn key_from_file(path: &Path, wallet: Option<Pubkey>) -> Result<SigningKey> {
    let raw = Zeroizing::new(fs::read(path).context("cannot read observer keypair file")?);
    // Borrow JSON elements so even malformed input leaves no partially decoded secret Vec.
    let elements: Vec<&RawValue> = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("invalid observer keypair file"))?;
    ensure!(
        elements.len() == 64,
        "observer keypair must contain 64 bytes"
    );
    let mut bytes = Zeroizing::new([0u8; 64]);
    for (byte, element) in bytes.iter_mut().zip(elements) {
        *byte = serde_json::from_str(element.get())
            .map_err(|_| anyhow::anyhow!("invalid observer keypair byte"))?;
    }
    checked_key(&bytes, wallet)
}

pub(super) fn key_from_base58(encoded: &str, wallet: Option<Pubkey>) -> Result<SigningKey> {
    let mut bytes = Zeroizing::new([0u8; 64]);
    ensure!(
        bs58::decode(encoded.trim()).onto(&mut bytes[..]).ok() == Some(64),
        "expected a base58 64-byte observer keypair"
    );
    checked_key(&bytes, wallet)
}

fn identity_key(path: &Path, wallet: Option<Pubkey>) -> Result<SigningKey> {
    #[derive(Deserialize)]
    struct Identity {
        wallet: String,
        keypair_path: PathBuf,
    }
    let entries: Vec<Identity> =
        serde_json::from_slice(&fs::read(path).context("cannot read AR_IO_IDENTITIES_FILE")?)
            .context("invalid AR_IO_IDENTITIES_FILE")?;
    let expected = match wallet {
        Some(wallet) => wallet,
        None => {
            let first = entries.first().context("empty AR_IO_IDENTITIES_FILE")?;
            ensure!(
                entries.iter().all(|entry| entry.wallet == first.wallet),
                "multiple identities; select an observer wallet"
            );
            first.wallet.parse().context("invalid observer wallet")?
        }
    };
    let name = expected.to_string();
    let entry = entries
        .iter()
        .find(|entry| entry.wallet == name)
        .context("observer wallet not in AR_IO_IDENTITIES_FILE")?;
    let file = path
        .parent()
        .unwrap_or(Path::new("."))
        .join(&entry.keypair_path);
    key_from_file(&file, Some(expected))
}

pub fn load_observer_keypair(wallet: Option<Pubkey>) -> Result<SigningKey> {
    for (path_var, key_var) in [
        ("OBSERVER_KEYPAIR_PATH", "OBSERVER_PRIVATE_KEY"),
        ("SOLANA_KEYPAIR_PATH", "SOLANA_PRIVATE_KEY"),
    ] {
        if let Some(path) = env::var_os(path_var).filter(|path| !path.is_empty()) {
            return key_from_file(Path::new(&path), wallet);
        }
        match env::var(key_var) {
            Ok(value) => {
                let encoded = Zeroizing::new(value);
                if !encoded.trim().is_empty() {
                    return key_from_base58(&encoded, wallet);
                }
            }
            Err(env::VarError::NotPresent) => (),
            Err(_) => bail!("invalid {key_var}"),
        }
    }
    let path = env::var_os("AR_IO_IDENTITIES_FILE").context("missing observer keypair")?;
    identity_key(Path::new(&path), wallet)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AccountMeta {
    pub(super) pubkey: Pubkey,
    pub(super) is_signer: bool,
    pub(super) is_writable: bool,
}

pub(super) struct Instruction {
    pub(super) program_id: Pubkey,
    pub(super) accounts: Vec<AccountMeta>,
    pub(super) data: Vec<u8>,
}

pub(super) fn encode_short_u16(mut value: u16, out: &mut Vec<u8>) {
    while value >= 128 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn compile_message(
    payer: Pubkey,
    blockhash: &[u8; 32],
    instructions: &[Instruction],
) -> Result<Vec<u8>> {
    let mut keys = vec![AccountMeta {
        pubkey: payer,
        is_signer: true,
        is_writable: true,
    }];
    for ix in instructions {
        let program = AccountMeta {
            pubkey: ix.program_id,
            is_signer: false,
            is_writable: false,
        };
        for meta in ix.accounts.iter().copied().chain([program]) {
            if let Some(key) = keys.iter_mut().find(|key| key.pubkey == meta.pubkey) {
                key.is_signer |= meta.is_signer;
                key.is_writable |= meta.is_writable;
            } else {
                ensure!(keys.len() < 256, "too many Solana account keys");
                keys.push(meta);
            }
        }
    }
    // Stable sort keeps the payer first and preserves order within each class.
    keys.sort_by_key(|key| (!key.is_signer, !key.is_writable));
    let signers = keys.iter().filter(|k| k.is_signer).count();
    ensure!(signers < 128, "too many legacy transaction signers");
    let readonly_signers = keys[..signers].iter().filter(|k| !k.is_writable).count();
    let readonly_unsigned = keys[signers..].iter().filter(|k| !k.is_writable).count();
    let mut message = vec![
        signers as u8,
        readonly_signers as u8,
        readonly_unsigned as u8,
    ];
    encode_short_u16(keys.len() as u16, &mut message);
    for key in &keys {
        message.extend_from_slice(key.pubkey.as_ref());
    }
    message.extend_from_slice(blockhash);
    encode_short_u16(instructions.len().try_into()?, &mut message);
    let index = |pubkey| keys.iter().position(|k| k.pubkey == pubkey).unwrap() as u8;
    for ix in instructions {
        message.push(index(ix.program_id));
        encode_short_u16(ix.accounts.len().try_into()?, &mut message);
        message.extend(ix.accounts.iter().map(|meta| index(meta.pubkey)));
        encode_short_u16(ix.data.len().try_into()?, &mut message);
        message.extend_from_slice(&ix.data);
    }
    Ok(message)
}

fn wire_transaction(signature: &[u8; 64], message: &[u8]) -> Result<String> {
    ensure!(
        message.first() == Some(&1),
        "expected only the observer signer"
    );
    let mut wire = Vec::with_capacity(65 + message.len());
    encode_short_u16(1, &mut wire);
    wire.extend_from_slice(signature);
    wire.extend_from_slice(message);
    ensure!(wire.len() <= 1232, "Solana transaction exceeds packet size");
    Ok(STANDARD.encode(wire))
}

fn sign_transaction(key: &SigningKey, message: &[u8]) -> Result<(String, String)> {
    let signature = key.sign(message).to_bytes();
    Ok((
        bs58::encode(signature).into_string(),
        wire_transaction(&signature, message)?,
    ))
}

pub(super) fn set_compute_unit_limit(units: u32) -> Instruction {
    let mut data = vec![2];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET,
        accounts: vec![],
        data,
    }
}

pub(super) fn set_compute_unit_price(micro_lamports: u64) -> Instruction {
    let mut data = vec![3];
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET,
        accounts: vec![],
        data,
    }
}

fn save_observations(
    program_id: Pubkey,
    observer: Pubkey,
    epoch_index: u64,
    results: &[u8; BITMAP_BYTES],
    count: u16,
    report_id: &[u8; 32],
) -> Result<Instruction> {
    let epoch = epoch_pda(&program_id, epoch_index)?.0;
    let observation = observation_pda(&program_id, epoch_index, &observer)?.0;
    let mut data = Vec::with_capacity(425);
    data.extend_from_slice(&SAVE_OBSERVATIONS);
    data.extend_from_slice(&epoch_index.to_le_bytes());
    data.extend_from_slice(results);
    data.extend_from_slice(&count.to_le_bytes());
    data.extend_from_slice(report_id);
    Ok(Instruction {
        program_id,
        accounts: vec![
            AccountMeta {
                pubkey: epoch,
                is_signer: false,
                is_writable: true,
            },
            AccountMeta {
                pubkey: observation,
                is_signer: false,
                is_writable: true,
            },
            AccountMeta {
                pubkey: observer,
                is_signer: true,
                is_writable: true,
            },
            AccountMeta {
                pubkey: Pubkey::default(),
                is_signer: false,
                is_writable: false,
            },
        ],
        data,
    })
}

fn is_already_submitted_error(error: &anyhow::Error) -> bool {
    let text = format!("{error:#}").to_ascii_lowercase();
    [
        "already in use",
        "already been processed",
        "alreadyprocessed",
    ]
    .iter()
    .any(|pattern| text.contains(pattern))
}

fn is_transient_submit_error(error: &anyhow::Error) -> bool {
    if error.is::<tokio::time::error::Elapsed>()
        || error.downcast_ref::<reqwest::Error>().is_some_and(|e| {
            e.is_timeout()
                || e.is_connect()
                || e.is_body()
                || e.is_request()
                || e.status()
                    .is_some_and(|s| matches!(s.as_u16(), 429 | 503 | 504))
        })
    {
        return true;
    }
    let text = format!("{error:#}").to_ascii_lowercase();
    [
        "network has progressed past the last block",
        "block height exceeded",
        "blockheightexceeded",
        "blockhash not found",
        "blockhashnotfound",
        "blockhash expired",
        "transactionexpiredtimeout",
        "was not confirmed",
        "timed out awaiting confirmation",
        "confirmation timeout",
        "socket hang up",
        "fetch failed",
        "econnreset",
        "etimedout",
        "econnrefused",
        "service unavailable",
        "gateway timeout",
        "too many requests",
        "\"__code\":1}",
        "\"__code\":1,",
    ]
    .iter()
    .any(|pattern| text.contains(pattern))
}

pub struct SolanaContractReportSink {
    client: SolanaObserverClient,
    signer: SigningKey,
    pub max_submit_attempts: usize,
}

impl SolanaContractReportSink {
    pub fn new(client: SolanaObserverClient, signer: SigningKey) -> Self {
        Self {
            client,
            signer,
            max_submit_attempts: 3,
        }
    }

    pub async fn save_report(
        &self,
        report: &ObserverReport,
        report_tx_id: &str,
    ) -> Result<Option<String>> {
        if report_tx_id.trim().is_empty() {
            return Ok(None);
        }
        let observer = address(&self.signer);
        let epoch = report.epoch_index;
        let status = self
            .client
            .get_epoch_observation_status(epoch, &observer)
            .await?;
        if !status.prescribed || status.already_observed || !status.window_open {
            return Ok(None);
        }
        ensure!(
            self.max_submit_attempts > 0,
            "expected at least one submit attempt"
        );
        let failed = failed_gateway_summary_from_report(report);
        for attempt in 1..=self.max_submit_attempts {
            match self.submit(epoch, &failed, report_tx_id).await {
                Ok(signature) => return Ok(Some(signature)),
                Err(error) if is_already_submitted_error(&error) => return Ok(None),
                Err(error)
                    if attempt == self.max_submit_attempts
                        || !is_transient_submit_error(&error) =>
                {
                    return Err(error);
                }
                Err(_) => (),
            }
            sleep(Duration::from_secs(if attempt == 1 { 1 } else { 3 })).await;
            // Re-read after backoff. If that read fails, the PDA init constraint still prevents duplicates.
            if let Ok(status) = self
                .client
                .get_epoch_observation_status(epoch, &observer)
                .await
                && (status.already_observed || !status.window_open)
            {
                return Ok(None);
            }
        }
        bail!("save_observations produced no signature")
    }

    async fn submit(
        &self,
        epoch_index: u64,
        failed: &[String],
        report_tx_id: &str,
    ) -> Result<String> {
        let (epoch, slots) = tokio::try_join!(
            self.client.fetch_epoch(epoch_index),
            self.client.fetch_gateway_registry()
        )?;
        let gateways = resolve_observation_gateway_count(
            &slots,
            epoch.active_gateway_count,
            epoch.start_timestamp,
            epoch_index,
        )?;
        let results =
            build_observation_bitmap(&gateways.addresses, failed, gateways.gateway_count)?;
        let observer = address(&self.signer);
        let instruction = save_observations(
            self.client.gar_program,
            observer,
            epoch_index,
            &results,
            gateways.gateway_count,
            &encode_report_tx_id(report_tx_id)?,
        )?;
        let price = self.priority_fee().await.unwrap_or(MIN_PRICE);
        let mut instructions = [
            set_compute_unit_limit(MAX_UNITS),
            set_compute_unit_price(price),
            instruction,
        ];
        let initial = self.latest_blockhash().await?;
        let simulation = compile_message(observer, &initial.0, &instructions)?;
        let units = self
            .estimate_units(wire_transaction(&[0; 64], &simulation)?)
            .await
            .unwrap_or(MAX_UNITS);
        instructions[0] = set_compute_unit_limit(units);
        // A slow simulation can consume much of the blockhash lifetime.
        let (blockhash, last_valid) = self.latest_blockhash().await.unwrap_or(initial);
        let message = compile_message(observer, &blockhash, &instructions)?;
        let (signature, wire) = sign_transaction(&self.signer, &message)?;
        let sent: String = self
            .client
            .rpc(
                "sendTransaction",
                json!([wire, {"encoding":"base64", "preflightCommitment":"confirmed"}]),
            )
            .await?;
        ensure!(
            sent == signature,
            "RPC returned a different transaction signature"
        );
        timeout(
            Duration::from_secs(90),
            self.confirm(&signature, last_valid),
        )
        .await
        .context("confirmation timeout")??;
        Ok(signature)
    }

    async fn priority_fee(&self) -> Result<u64> {
        let recent: Vec<Value> = self
            .client
            .rpc("getRecentPrioritizationFees", json!([]))
            .await?;
        Ok(priority_fee_from_slots(&recent, MIN_PRICE))
    }

    async fn latest_blockhash(&self) -> Result<([u8; 32], u64)> {
        let result: Value = self
            .client
            .rpc("getLatestBlockhash", json!([{"commitment":"confirmed"}]))
            .await?;
        let value = &result["value"];
        let hash = value["blockhash"].as_str().context("missing blockhash")?;
        let mut bytes = [0u8; 32];
        ensure!(
            bs58::decode(hash).onto(&mut bytes[..])? == 32,
            "invalid blockhash"
        );
        Ok((
            bytes,
            value["lastValidBlockHeight"]
                .as_u64()
                .context("missing last valid block height")?,
        ))
    }

    async fn estimate_units(&self, wire: String) -> Result<u32> {
        let result: Value = self.client.rpc("simulateTransaction", json!([wire, {"encoding":"base64", "sigVerify":false, "replaceRecentBlockhash":true}])).await?;
        let value = &result["value"];
        ensure!(value["err"].is_null(), "simulation failed");
        let units = value["unitsConsumed"]
            .as_u64()
            .context("missing simulated compute units")?;
        Ok(units
            .saturating_mul(13)
            .div_ceil(10)
            .clamp(10_000, MAX_UNITS as u64) as u32)
    }

    async fn confirm(&self, signature: &str, last_valid: u64) -> Result<()> {
        loop {
            let statuses: Value = self
                .client
                .rpc("getSignatureStatuses", json!([[signature]]))
                .await?;
            let status = statuses["value"]
                .get(0)
                .context("missing signature status")?;
            if !status.is_null() {
                let error = status
                    .get("err")
                    .context("missing signature status error field")?;
                ensure!(error.is_null(), "save_observations failed: {error}");
                if matches!(
                    status["confirmationStatus"].as_str(),
                    Some("confirmed" | "finalized")
                ) {
                    return Ok(());
                }
            }
            let height: u64 = self
                .client
                .rpc("getBlockHeight", json!([{"commitment":"confirmed"}]))
                .await?;
            ensure!(height <= last_valid, "block height exceeded");
            sleep(Duration::from_millis(500)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observer::solana::{ARIO_GAR_PROGRAM_ID, gateway_registry_pda};
    use axum::{Json, Router, extract::State, routing::post};
    use ed25519_dalek::Signature;
    use std::sync::{Arc, Mutex};

    #[test]
    fn compact_lengths() {
        for (n, expected) in [
            (0, vec![0]),
            (127, vec![127]),
            (128, vec![128, 1]),
            (425, vec![169, 3]),
            (16383, vec![255, 127]),
            (16384, vec![128, 128, 1]),
            (65535, vec![255, 255, 3]),
        ] {
            let mut out = vec![];
            encode_short_u16(n, &mut out);
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn keypair_sources_check_both_public_keys() -> Result<()> {
        let key = SigningKey::from_bytes(&[3; 32]);
        let wallet = address(&key);
        let mut bytes = key.to_keypair_bytes();
        let encoded = bs58::encode(bytes).into_string();
        assert_eq!(address(&key_from_base58(&encoded, Some(wallet))?), wallet);
        assert!(key_from_base58(&encoded, Some(Pubkey::default())).is_err());
        let dir = tempfile::tempdir()?;
        let identities = dir.path().join("identities.json");
        fs::write(&identities, json!([{"host":"example.test","wallet":wallet.to_string(),"keypair_path":"observer.json"}]).to_string())?;
        fs::write(
            dir.path().join("observer.json"),
            serde_json::to_vec(&bytes[..])?,
        )?;
        assert_eq!(address(&identity_key(&identities, None)?), wallet);
        bytes[63] ^= 1;
        assert!(key_from_base58(&bs58::encode(bytes).into_string(), None).is_err());
        Ok(())
    }

    #[test]
    fn legacy_message_merges_privileges_and_signs_wire_bytes() -> Result<()> {
        let key = SigningKey::from_bytes(&[7; 32]);
        let payer = address(&key);
        let other = Pubkey::new_from_array([5; 32]);
        let mut ix = Instruction {
            program_id: ARIO_GAR_PROGRAM_ID,
            accounts: vec![
                AccountMeta {
                    pubkey: other,
                    is_signer: false,
                    is_writable: false,
                },
                AccountMeta {
                    pubkey: payer,
                    is_signer: false,
                    is_writable: false,
                },
                AccountMeta {
                    pubkey: other,
                    is_signer: false,
                    is_writable: true,
                },
            ],
            data: vec![42],
        };
        let message = compile_message(payer, &[8; 32], std::slice::from_ref(&ix))?;
        assert_eq!(&message[..4], &[1, 0, 1, 3]);
        assert_eq!(&message[4..36], payer.as_ref());
        assert_eq!(&message[36..68], other.as_ref());
        assert_eq!(&message[68..100], ARIO_GAR_PROGRAM_ID.as_ref());
        assert_eq!(&message[100..132], &[8; 32]);
        assert_eq!(&message[132..], &[1, 2, 3, 1, 0, 1, 1, 42]);
        let (signature, wire) = sign_transaction(&key, &message)?;
        let bytes = STANDARD.decode(wire)?;
        assert_eq!(bytes[0], 1);
        assert_eq!(bs58::encode(&bytes[1..65]).into_string(), signature);
        assert_eq!(&bytes[65..], message);
        key.verifying_key().verify_strict(
            &bytes[65..],
            &Signature::from_bytes(bytes[1..65].try_into()?),
        )?;
        ix.accounts.push(AccountMeta {
            pubkey: Pubkey::default(),
            is_signer: true,
            is_writable: false,
        });
        let message = compile_message(payer, &[8; 32], &[ix])?;
        assert_eq!(&message[..4], &[2, 1, 1, 4]);
        assert_eq!(&message[36..68], &[0; 32]);
        assert!(sign_transaction(&key, &message).is_err());
        Ok(())
    }

    #[test]
    fn save_observations_layout() -> Result<()> {
        let observer = Pubkey::new_from_array([7; 32]);
        let program = ARIO_GAR_PROGRAM_ID;
        let epoch = 0x0102030405060708;
        let ix = save_observations(program, observer, epoch, &[13; 375], 513, &[9; 32])?;
        assert_eq!(ix.program_id, program);
        assert_eq!(ix.data.len(), 425);
        assert_eq!(&ix.data[..8], &[211, 24, 3, 224, 44, 64, 165, 119]);
        assert_eq!(&ix.data[8..16], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(&ix.data[16..391], &[13; 375]);
        assert_eq!(&ix.data[391..393], &[1, 2]);
        assert_eq!(&ix.data[393..], &[9; 32]);
        assert_eq!(
            ix.accounts
                .iter()
                .map(|m| (m.pubkey, m.is_signer, m.is_writable))
                .collect::<Vec<_>>(),
            [
                (epoch_pda(&program, epoch)?.0, false, true),
                (observation_pda(&program, epoch, &observer)?.0, false, true),
                (observer, true, true),
                (Pubkey::default(), false, false),
            ]
        );
        assert_eq!(set_compute_unit_limit(513).data, [2, 1, 2, 0, 0]);
        assert_eq!(
            set_compute_unit_price(513).data,
            [3, 1, 2, 0, 0, 0, 0, 0, 0]
        );
        Ok(())
    }

    #[test]
    fn classify_submit_errors() {
        for text in [
            "Allocate: account already in use",
            "already been processed",
            "AlreadyProcessed",
        ] {
            assert!(is_already_submitted_error(
                &anyhow::anyhow!(text).context("send")
            ));
        }
        for text in [
            "Block height exceeded",
            "Too Many Requests",
            "BlockhashNotFound",
            "confirmation timeout",
        ] {
            assert!(is_transient_submit_error(
                &anyhow::anyhow!(text).context("send")
            ));
        }
        let error = anyhow::anyhow!("custom program error: 0x1711");
        assert!(!is_transient_submit_error(&error));
        assert!(!is_already_submitted_error(&error));
    }

    #[derive(Default)]
    struct Mock {
        not_prescribed: bool,
        closed: bool,
        observed: bool,
        fail_first: bool,
        landed: bool,
        epoch_reads: usize,
        blockhashes: u8,
        signatures: Vec<String>,
        polls: usize,
    }

    type Shared = Arc<Mutex<Mock>>;

    async fn rpc(State(shared): State<Shared>, Json(req): Json<Value>) -> Json<Value> {
        let mut state = shared.lock().unwrap();
        let params = &req["params"];
        let program = ARIO_GAR_PROGRAM_ID;
        let result = match req["method"].as_str().unwrap() {
            "getAccountInfo" => {
                let (epoch, bump) = epoch_pda(&program, 42).unwrap();
                let data = if params[0] == epoch.to_string() {
                    state.epoch_reads += 1;
                    let mut bytes = vec![0; 9408];
                    bytes[..8].copy_from_slice(&[93, 83, 120, 89, 151, 138, 152, 108]);
                    bytes[8] = 42;
                    bytes[16] = 1;
                    if !state.closed {
                        bytes[24..32].copy_from_slice(&i64::MAX.to_le_bytes());
                    }
                    bytes[112] = 1;
                    bytes[124] = u8::from(!state.not_prescribed);
                    bytes[129] = 1;
                    bytes[130] = bump;
                    bytes[6132..6164]
                        .copy_from_slice(address(&SigningKey::from_bytes(&[7; 32])).as_ref());
                    bytes[9396] =
                        u8::from(state.observed || (state.landed && !state.signatures.is_empty()));
                    bytes
                } else {
                    assert_eq!(
                        params[0],
                        gateway_registry_pda(&program).unwrap().0.to_string()
                    );
                    let mut bytes = vec![0; 168_056];
                    bytes[..8].copy_from_slice(&[207, 115, 197, 33, 28, 106, 182, 209]);
                    bytes[40] = 1;
                    bytes[48..80].fill(5);
                    bytes
                };
                json!({"value":{"owner":program.to_string(),"data":[STANDARD.encode(data),"base64"],"executable":false}})
            }
            "getRecentPrioritizationFees" => json!([{"prioritizationFee":20000}]),
            "getLatestBlockhash" => {
                state.blockhashes += 1;
                json!({"value":{"blockhash":bs58::encode([state.blockhashes;32]).into_string(),"lastValidBlockHeight":100}})
            }
            "simulateTransaction" => {
                assert_eq!(params[1]["sigVerify"], false);
                json!({"value":{"err":null,"unitsConsumed":100000}})
            }
            "sendTransaction" => {
                let wire = STANDARD.decode(params[0].as_str().unwrap()).unwrap();
                let signature = bs58::encode(&wire[1..65]).into_string();
                state.signatures.push(signature.clone());
                if state.fail_first && state.signatures.len() == 1 {
                    return Json(
                        json!({"jsonrpc":"2.0","id":1,"error":{"message":"block height exceeded"}}),
                    );
                }
                json!(signature)
            }
            "getSignatureStatuses" => {
                assert_eq!(params[0][0], state.signatures.last().unwrap().as_str());
                state.polls += 1;
                if state.polls == 1 {
                    json!({"value":[null]})
                } else {
                    json!({"value":[{"err":null,"confirmationStatus":"confirmed"}]})
                }
            }
            "getBlockHeight" => json!(99),
            _ => panic!("unexpected RPC"),
        };
        Json(json!({"jsonrpc":"2.0","id":1,"result":result}))
    }

    async fn run(mock: Mock, id: &str) -> Result<(Shared, Option<String>)> {
        let shared = Arc::new(Mutex::new(mock));
        let app = Router::new()
            .route("/", post(rpc))
            .with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}/", listener.local_addr()?).parse()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client =
            SolanaObserverClient::new(reqwest::Client::builder().no_proxy().build()?, endpoint);
        let key = SigningKey::from_bytes(&[7; 32]);
        let report = ObserverReport {
            format_version: 2,
            observer_address: address(&key).to_string(),
            epoch_index: 42,
            epoch_start_timestamp: 1000,
            epoch_end_timestamp: 2000,
            epoch_start_height: 0,
            generated_at: 1,
            gateway_assessments: Default::default(),
        };
        let result = SolanaContractReportSink::new(client, key)
            .save_report(&report, id)
            .await;
        server.abort();
        Ok((shared, result?))
    }

    const REPORT_ID: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[tokio::test]
    async fn preflight_skips_missing_id_or_ineligible_epoch() -> Result<()> {
        let (shared, result) = run(Mock::default(), "  ").await?;
        assert_eq!(result, None);
        assert_eq!(shared.lock().unwrap().epoch_reads, 0);
        for mock in [
            Mock {
                not_prescribed: true,
                ..Default::default()
            },
            Mock {
                closed: true,
                ..Default::default()
            },
            Mock {
                observed: true,
                ..Default::default()
            },
        ] {
            let (shared, result) = run(mock, REPORT_ID).await?;
            assert_eq!(result, None);
            let state = shared.lock().unwrap();
            assert_eq!(state.epoch_reads, 1);
            assert!(state.signatures.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn submit_and_confirm() -> Result<()> {
        let (shared, result) = run(Mock::default(), REPORT_ID).await?;
        let state = shared.lock().unwrap();
        assert_eq!(state.signatures, [result.unwrap()]);
        assert_eq!(state.polls, 2);
        assert_eq!(state.blockhashes, 2);
        Ok(())
    }

    #[tokio::test]
    async fn retry_transient_with_fresh_blockhash() -> Result<()> {
        let (shared, result) = run(
            Mock {
                fail_first: true,
                ..Default::default()
            },
            REPORT_ID,
        )
        .await?;
        let state = shared.lock().unwrap();
        assert_eq!(state.epoch_reads, 4);
        assert_eq!(state.signatures.len(), 2);
        assert_ne!(state.signatures[0], state.signatures[1]);
        assert_eq!(Some(&state.signatures[1]), result.as_ref());
        Ok(())
    }

    #[tokio::test]
    async fn already_observed_before_retry() -> Result<()> {
        let (shared, result) = run(
            Mock {
                fail_first: true,
                landed: true,
                ..Default::default()
            },
            REPORT_ID,
        )
        .await?;
        assert_eq!(result, None);
        let state = shared.lock().unwrap();
        assert_eq!(state.epoch_reads, 3);
        assert_eq!(state.signatures.len(), 1);
        Ok(())
    }
}
