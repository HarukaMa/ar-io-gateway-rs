use std::{collections::BTreeMap, fs, io::ErrorKind, path::Path};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    report::{GatewayAssessment, write_atomic},
    solana::EpochParams,
};

const STABILITY_BUFFER_MS: i64 = 2_160_000;
const SUBMISSION_BUFFER_MS: i64 = 4_320_000;
const STATE_FILE: &str = "observation-state.json";

// Node's customHashPRNG hashes the entire previous digest, not just its first word.
pub(super) fn random_sequence(seed: &[u8]) -> impl Iterator<Item = f64> + use<> {
    let mut hash: [u8; 32] = Sha256::digest(seed).into();
    std::iter::repeat_with(move || {
        let word = u64::from_be_bytes(hash[..8].try_into().unwrap());
        hash = Sha256::digest(hash).into();
        word as f64 / 18446744073709551616.0
    })
}

pub(super) fn composite_entropy(directory: &Path, shared: &[u8; 32]) -> Result<[u8; 32]> {
    let path = directory.join("local-seed");
    let seed = match fs::read(&path) {
        Ok(seed) => seed,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut seed = vec![0u8; 32];
            // SAFETY: the buffer is writable for exactly seed.len() bytes.
            let ok = unsafe { aws_lc_sys::RAND_bytes(seed.as_mut_ptr(), seed.len()) };
            ensure!(ok == 1, "observer seed generation failed");
            write_atomic(&path, &seed)?;
            seed
        }
        Err(e) => return Err(e.into()),
    };
    ensure!(seed.len() == 32, "invalid observer seed");
    Ok(Sha256::new()
        .chain_update(seed)
        .chain_update(shared)
        .finalize()
        .into())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScheduledObservation {
    pub id: String,
    pub fqdn: String,
    pub scheduled_at: f64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationState {
    pub epoch_index: u64,
    pub observer_address: String,
    pub epoch_start_timestamp: i64,
    pub epoch_end_timestamp: i64,
    pub epoch_start_height: u64,
    pub entropy: [u8; 32],
    pub shared_entropy: [u8; 32],
    pub window_start: f64,
    pub window_end: f64,
    pub pending_observations: Vec<ScheduledObservation>,
    pub expected_wallets: BTreeMap<String, Vec<String>>,
    pub gateway_observations: BTreeMap<String, Vec<GatewayAssessment>>,
    pub prescribed_names: Vec<String>,
    pub chosen_names: Vec<String>,
    pub report_submitted: bool,
    pub submission_deadline_exceeded: bool,
}

impl ObservationState {
    pub fn new(
        epoch: &EpochParams,
        observer_address: String,
        expected_wallets: BTreeMap<String, Vec<String>>,
        entropy: [u8; 32],
        shared_entropy: [u8; 32],
    ) -> Result<Self> {
        let length = (epoch.epoch_end_ms as f64 - epoch.epoch_start_ms as f64) * 0.5;
        let earliest = epoch.epoch_start_ms as f64 + STABILITY_BUFFER_MS as f64;
        let available = epoch.epoch_end_ms as f64 - SUBMISSION_BUFFER_MS as f64 - length - earliest;
        ensure!(
            available > 0.0,
            "epoch too short for observation window and buffers"
        );
        let mut rng = random_sequence(&entropy);
        let window_start = earliest + rng.next().unwrap() * available;
        let mut assignments: Vec<_> = expected_wallets.keys().flat_map(|host| [host; 3]).collect();
        for i in (1..assignments.len()).rev() {
            let j = (rng.next().unwrap() * (i + 1) as f64) as usize;
            assignments.swap(i, j.min(i));
        }
        let slot = length / assignments.len().max(1) as f64;
        let pending_observations = assignments
            .into_iter()
            .enumerate()
            .map(|(i, fqdn)| ScheduledObservation {
                id: format!("{fqdn}:{i}"),
                fqdn: fqdn.clone(),
                scheduled_at: window_start + i as f64 * slot + rng.next().unwrap() * slot * 0.8,
            })
            .collect();
        Ok(Self {
            epoch_index: epoch.active_epoch_index,
            observer_address,
            epoch_start_timestamp: epoch.epoch_start_ms,
            epoch_end_timestamp: epoch.epoch_end_ms,
            epoch_start_height: epoch.epoch_start_height,
            entropy,
            shared_entropy,
            window_start,
            window_end: window_start + length,
            pending_observations,
            expected_wallets,
            gateway_observations: BTreeMap::new(),
            prescribed_names: vec![],
            chosen_names: vec![],
            report_submitted: false,
            submission_deadline_exceeded: false,
        })
    }

    pub fn load(directory: &Path) -> Result<Option<Self>> {
        match fs::read(directory.join(STATE_FILE)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, directory: &Path) -> Result<()> {
        write_atomic(&directory.join(STATE_FILE), &serde_json::to_vec(self)?)
    }

    pub fn drop_at(&self) -> i64 {
        ((self.window_end.ceil() as i64) + SUBMISSION_BUFFER_MS)
            .min(self.epoch_end_timestamp - 1_200_000)
    }

    pub fn apply_deadlines(&mut self, now: i64) {
        if now >= self.drop_at() {
            self.pending_observations.clear();
        }
        if now >= self.epoch_end_timestamp - 300_000 {
            self.submission_deadline_exceeded = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn fixture() -> ObservationState {
        ObservationState::new(
            &EpochParams {
                active_epoch_index: 5,
                epoch_start_ms: 1000,
                epoch_end_ms: 86_401_000,
                epoch_start_height: 0,
            },
            "observer".into(),
            BTreeMap::from([
                ("a.test".into(), vec!["a".into(), "b".into()]),
                ("b.test".into(), vec!["c".into()]),
            ]),
            [1; 32],
            [2; 32],
        )
        .unwrap()
    }

    #[test]
    fn schedule_is_deterministic_and_bounded() {
        let state = fixture();
        assert_eq!(state.pending_observations, fixture().pending_observations);
        assert!(state.window_start >= 2_161_000.0);
        assert!(state.window_end <= 86_401_000.0 - 4_320_000.0);
        assert_eq!(state.window_end - state.window_start, 43_200_000.0);
        assert_eq!(state.pending_observations.len(), 6);
        assert_eq!(
            state
                .pending_observations
                .iter()
                .filter(|s| s.fqdn == "a.test")
                .count(),
            3
        );
        for (i, task) in state.pending_observations.iter().enumerate() {
            let start = state.window_start + i as f64 * 7_200_000.0;
            assert!((start..start + 5_760_000.0).contains(&task.scheduled_at));
        }
    }

    #[test]
    fn deadlines_drop_pending_then_close() {
        for end in [50_000_000.0, 82_000_000.0] {
            let mut state = fixture();
            state.window_end = end;
            let drop_at = (end as i64 + 4_320_000).min(85_201_000);
            state.apply_deadlines(drop_at - 1);
            assert_eq!(state.pending_observations.len(), 6);
            state.apply_deadlines(drop_at);
            assert!(state.pending_observations.is_empty());
            assert!(!state.submission_deadline_exceeded);
            state.apply_deadlines(86_101_000);
            assert!(state.submission_deadline_exceeded);
        }
    }

    #[test]
    fn persisted_entropy_and_pending_work_survive_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let seed = composite_entropy(dir.path(), &[1; 32])?;
        assert_eq!(seed, composite_entropy(dir.path(), &[1; 32])?);
        assert_ne!(seed, composite_entropy(dir.path(), &[2; 32])?);
        assert!(ObservationState::load(dir.path())?.is_none());
        let mut state = fixture();
        state.pending_observations.pop();
        state.save(dir.path())?;
        let restored = ObservationState::load(dir.path())?.unwrap();
        assert_eq!(restored.pending_observations.len(), 5);
        assert_eq!(restored.epoch_index, 5);
        assert_eq!(restored.expected_wallets, state.expected_wallets);
        Ok(())
    }
}
