use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::Path,
};

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub const REPORT_FORMAT_VERSION: u32 = 2;
pub const MAJORITY_VOTE_THRESHOLD: usize = 2;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObserverReport {
    pub format_version: u32,
    pub observer_address: String,
    pub epoch_index: u64,
    pub epoch_start_timestamp: i64,
    pub epoch_end_timestamp: i64,
    pub epoch_start_height: u64,
    // Unix seconds, unlike the two epoch timestamps (milliseconds).
    pub generated_at: u64,
    pub gateway_assessments: BTreeMap<String, GatewayAssessment>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayAssessment {
    pub ownership_assessment: OwnershipAssessment,
    pub arns_assessments: GatewayArnsAssessments,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_assessments: Option<GatewayOffsetAssessments>,
    pub pass: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rounds: Vec<GatewayRound>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayRound {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessed_at: Option<u64>,
    pub pass: bool,
    pub ownership_pass: bool,
    pub arns_pass: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arns_inconclusive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_pass: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_inconclusive: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub failed_names: BTreeMap<String, FailedName>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub name_totals_ms: BTreeMap<String, f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailedName {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_status_code: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipAssessment {
    pub expected_wallets: Vec<String>,
    pub observed_wallet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_release: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timings: Option<Timings>,
    pub pass: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayArnsAssessments {
    pub prescribed_names: BTreeMap<String, ArnsNameAssessment>,
    pub chosen_names: BTreeMap<String, ArnsNameAssessment>,
    pub pass: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inconclusive: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArnsNameAssessment {
    pub assessed_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_status_code: Option<u16>,
    pub expected_id: Option<String>,
    pub resolved_id: Option<String>,
    pub expected_data_hash: Option<String>,
    pub resolved_data_hash: Option<String>,
    pub pass: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timings: Option<Timings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_timings: Option<Timings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inconclusive: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Timings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    // Unix milliseconds; the phases below are elapsed milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_byte: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayOffsetAssessments {
    pub planned_offsets: Vec<u64>,
    pub assessments: Vec<OffsetSamplingAssessment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validated_offset: Option<u64>,
    pub pass: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inconclusive: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OffsetSamplingAssessment {
    pub assessed_at: u64,
    pub offset: u64,
    pub pass: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_category: Option<OffsetFailureCategory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_gateway_available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timings: Option<Timings>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OffsetFailureCategory {
    Timeout,
    Network,
    HttpStatus,
    InvalidChunk,
    BadProof,
    Unverifiable,
}

impl GatewayRound {
    fn from_observation(observation: &GatewayAssessment) -> Self {
        let arns = &observation.arns_assessments;
        let offsets = observation.offset_assessments.as_ref();
        let mut round = Self {
            // No round-level timestamp in saved observations. Use the last probe.
            assessed_at: offsets
                .into_iter()
                .flat_map(|o| &o.assessments)
                .map(|sample| sample.assessed_at)
                .chain(
                    observation
                        .ownership_assessment
                        .timings
                        .as_ref()
                        .and_then(|t| t.end)
                        .and_then(|ms| u64::try_from(ms).ok())
                        .map(|ms| ms / 1000),
                )
                .max(),
            pass: observation.pass,
            ownership_pass: observation.ownership_assessment.pass,
            arns_pass: arns.pass,
            arns_inconclusive: arns.inconclusive,
            offset_pass: offsets.map(|o| o.pass),
            offset_inconclusive: offsets.and_then(|o| o.inconclusive),
            ..Default::default()
        };
        for (name, probe) in arns.prescribed_names.iter().chain(&arns.chosen_names) {
            round.assessed_at = round.assessed_at.max(Some(probe.assessed_at));
            if !probe.pass && probe.inconclusive != Some(true) {
                round.failed_names.insert(
                    name.clone(),
                    FailedName {
                        failure_reason: probe.failure_reason.clone(),
                        expected_status_code: probe.expected_status_code,
                        resolved_status_code: probe.resolved_status_code,
                    },
                );
            }
            if let Some(total) = probe.timings.as_ref().and_then(|t| t.total) {
                round.name_totals_ms.insert(name.clone(), total);
            }
        }
        round
    }
}

/// Observations are in completion order. Only the composite verdict is voted.
pub fn aggregate_gateway_observations(
    observations: &[GatewayAssessment],
    expected_wallets: &[String],
) -> GatewayAssessment {
    let Some(last) = observations.last() else {
        return GatewayAssessment {
            ownership_assessment: OwnershipAssessment {
                expected_wallets: expected_wallets.to_vec(),
                failure_reason: Some("No observations completed".into()),
                ..Default::default()
            },
            ..Default::default()
        };
    };
    let mut best = observations
        .iter()
        .rfind(|o| o.pass)
        .unwrap_or(last)
        .clone();
    best.pass = observations.iter().filter(|o| o.pass).count() >= MAJORITY_VOTE_THRESHOLD;
    best.rounds = observations
        .iter()
        .map(GatewayRound::from_observation)
        .collect();
    best
}

pub fn failed_gateway_summary_from_report(report: &ObserverReport) -> Vec<String> {
    let mut failed = BTreeSet::new();
    for assessment in report.gateway_assessments.values() {
        let ownership = &assessment.ownership_assessment;
        for wallet in &ownership.expected_wallets {
            if !assessment.pass || ownership.observed_wallet.as_ref() != Some(wallet) {
                failed.insert(wallet.clone());
            }
        }
    }
    failed.into_iter().collect()
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::Builder::new()
        .suffix(".tmp")
        .tempfile_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    let pending = temp.into_temp_path();
    #[cfg(windows)]
    {
        for attempt in 0..8 {
            match std::fs::rename(&pending, path) {
                Ok(()) => {
                    let _ = pending.keep();
                    return Ok(());
                }
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied && attempt < 7 => {
                    std::thread::sleep(std::time::Duration::from_millis(25 * (attempt + 1)));
                }
                Err(err) => {
                    return Err(anyhow::Error::from(err)
                        .context(format!("atomic write target {}", path.display())));
                }
            }
        }
        unreachable!()
    }
    #[cfg(not(windows))]
    {
        pending.persist(path).map_err(|err| {
            anyhow::Error::from(err).context(format!("atomic write target {}", path.display()))
        })?;
        Ok(())
    }
}

impl ObserverReport {
    pub fn to_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }

    pub fn write_to(&self, directory: &Path) -> Result<()> {
        write_atomic(
            &directory.join(format!("epoch-{}.json", self.epoch_index)),
            &self.to_json()?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report() -> ObserverReport {
        ObserverReport {
            format_version: REPORT_FORMAT_VERSION,
            observer_address: "observer".into(),
            epoch_index: 9,
            epoch_start_timestamp: 1000,
            epoch_end_timestamp: 2000,
            epoch_start_height: 0,
            generated_at: 2,
            gateway_assessments: BTreeMap::new(),
        }
    }

    fn sample(expected: &[&str], observed: Option<&str>, pass: bool) -> GatewayAssessment {
        GatewayAssessment {
            ownership_assessment: OwnershipAssessment {
                expected_wallets: expected.iter().map(|s| s.to_string()).collect(),
                observed_wallet: observed.map(str::to_owned),
                pass: observed.is_some_and(|w| expected.contains(&w)),
                ..Default::default()
            },
            pass,
            ..Default::default()
        }
    }

    #[test]
    fn latest_passing_details_and_majority_verdict_are_independent() {
        for (votes, verdict, best) in [
            ([false, false, false], false, 2),
            ([false, true, false], false, 1),
            ([true, true, false], true, 1),
            ([true, true, true], true, 2),
        ] {
            let observations: Vec<_> = votes
                .into_iter()
                .enumerate()
                .map(|(index, pass)| {
                    let mut observation = sample(&["A"], Some("A"), pass);
                    observation.offset_assessments = Some(GatewayOffsetAssessments {
                        planned_offsets: vec![index as u64],
                        pass,
                        ..Default::default()
                    });
                    observation
                })
                .collect();
            let mut expected = observations[best].clone();
            expected.pass = verdict;
            let mut result = aggregate_gateway_observations(&observations, &[]);
            assert_eq!(
                result.rounds.iter().map(|r| r.pass).collect::<Vec<_>>(),
                votes
            );
            result.rounds.clear();
            assert_eq!(result, expected);
        }
    }

    #[test]
    fn rounds_explain_failed_majority_with_passing_details() {
        let mut failed = sample(&["A"], Some("A"), false);
        failed.offset_assessments = Some(GatewayOffsetAssessments {
            inconclusive: Some(true),
            ..Default::default()
        });
        failed.arns_assessments.chosen_names.insert(
            "name".into(),
            ArnsNameAssessment {
                assessed_at: 123,
                expected_status_code: Some(200),
                resolved_status_code: Some(503),
                failure_reason: Some("observed GET: HTTP 503".into()),
                timings: Some(Timings {
                    total: Some(25.5),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let mut passed = sample(&["A"], Some("A"), true);
        passed.arns_assessments.pass = true;
        let result = aggregate_gateway_observations(&[failed.clone(), failed, passed], &[]);
        assert!(!result.pass);
        assert!(result.arns_assessments.pass);
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(
            value["rounds"][0],
            json!({
                "assessedAt":123,"pass":false,"ownershipPass":true,"arnsPass":false,
                "offsetPass":false,"offsetInconclusive":true,
                "failedNames":{"name":{"failureReason":"observed GET: HTTP 503",
                    "expectedStatusCode":200,"resolvedStatusCode":503}},
                "nameTotalsMs":{"name":25.5}
            })
        );
        assert_eq!(
            value["rounds"][2],
            json!({"pass":true,"ownershipPass":true,"arnsPass":true})
        );
        assert_eq!(
            serde_json::from_value::<GatewayAssessment>(value).unwrap(),
            result
        );
    }

    #[test]
    fn only_registered_wallets_fail_and_composite_pass_controls_the_matching_one() {
        let mut report = report();
        report.gateway_assessments = BTreeMap::from([
            ("shared".into(), sample(&["Z", "A"], Some("A"), true)),
            ("other".into(), sample(&["B"], Some("unrelated"), false)),
            ("lost".into(), sample(&["C", "B"], None, true)),
            ("failed".into(), sample(&["F"], Some("F"), false)),
        ]);
        assert_eq!(
            failed_gateway_summary_from_report(&report),
            ["B", "C", "F", "Z"]
        );
    }

    #[test]
    fn empty_observations_and_atomic_report_shape() {
        let mut report = report();
        let directory = tempfile::tempdir().unwrap();
        report.write_to(directory.path()).unwrap();
        report.gateway_assessments.insert(
            "host".into(),
            aggregate_gateway_observations(&[], &["A".into()]),
        );
        report.write_to(directory.path()).unwrap();
        let bytes = std::fs::read(directory.path().join("epoch-9.json")).unwrap();
        assert_eq!(ObserverReport::from_json(&bytes).unwrap(), report);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            json!({
                "formatVersion":2,"observerAddress":"observer","epochIndex":9,
                "epochStartTimestamp":1000,"epochEndTimestamp":2000,"epochStartHeight":0,"generatedAt":2,
                "gatewayAssessments":{"host":{
                    "ownershipAssessment":{"expectedWallets":["A"],"observedWallet":null,"failureReason":"No observations completed","pass":false},
                    "arnsAssessments":{"prescribedNames":{},"chosenNames":{},"pass":false},"pass":false
                }}
            })
        );
    }

    #[test]
    fn assessment_roundtrip_preserves_nulls_and_omits_absent_fields() {
        let value = json!({
            "ownershipAssessment":{"expectedWallets":["A"],"observedWallet":"A","observedRelease":"r86","pass":true},
            "arnsAssessments":{"prescribedNames":{"name":{
                "assessedAt":123,"expectedId":"id","resolvedId":null,"expectedStatusCode":200,"resolvedStatusCode":503,
                "expectedDataHash":null,"resolvedDataHash":null,"pass":false,"timings":{"firstByte":0.25}
            }},"chosenNames":{},"pass":false},
            "offsetAssessments":{"plannedOffsets":[1],"assessments":[{
                "assessedAt":123,"offset":1,"pass":false,"failureCategory":"bad_proof","referenceGatewayAvailable":true
            }],"inconclusive":false,"pass":false},"pass":false
        });
        let assessment: GatewayAssessment = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(assessment).unwrap(), value);
    }
}
