use std::collections::BTreeMap;

use chrono::Utc;
use rsi_core::id::new_judge_eval_id;
use rsi_core::{
    HumanCalibrationSample, JudgeCalibrationReport, PairwiseJudgeVote, ProxyCalibrationReport,
    ProxyOutcomeRecord, RsiError, RubricPanelResult, RubricSpec,
};

pub struct RubricJudgeEngine;

impl RubricJudgeEngine {
    fn normalize_winner(raw_winner: &str, swapped: bool) -> Result<&'static str, RsiError> {
        let lower = raw_winner.trim().to_ascii_lowercase();
        match (lower.as_str(), swapped) {
            ("first", false) | ("second", true) => Ok("candidate"),
            ("second", false) | ("first", true) => Ok("baseline"),
            ("tie", _) => Ok("tie"),
            _ => Err(RsiError::InvalidInput(format!(
                "invalid pairwise judge raw_winner '{raw_winner}' (expected 'first', 'second', or 'tie')"
            ))),
        }
    }

    pub fn evaluate_pairwise_panel(
        rubric: &RubricSpec,
        votes: &[PairwiseJudgeVote],
    ) -> Result<RubricPanelResult, RsiError> {
        if votes.is_empty() {
            return Err(RsiError::InvalidInput(
                "cannot evaluate empty pairwise judge panel".to_string(),
            ));
        }

        let mut cand_wins = 0usize;
        let mut base_wins = 0usize;
        let mut ties = 0usize;

        type PairJudgeOrders<'a> = BTreeMap<(String, String), (Vec<&'a str>, Vec<&'a str>)>;
        let mut by_pair_judge: PairJudgeOrders<'_> = BTreeMap::new();
        let mut by_pair_distinct: BTreeMap<String, BTreeMap<String, &str>> = BTreeMap::new();
        let mut distinct_judges = std::collections::BTreeSet::new();

        for v in votes {
            if v.judge_id == v.candidate_agent_id {
                return Err(RsiError::IntegrityViolation(format!(
                    "judge-candidate separation violated: judge '{}' == candidate agent",
                    v.judge_id
                )));
            }
            if let (Some(ref jm), Some(ref cm)) = (&v.judge_model, &v.candidate_model) {
                if jm == cm {
                    return Err(RsiError::IntegrityViolation(format!(
                        "judge-candidate model separation violated: judge_model '{}' == candidate_model",
                        jm
                    )));
                }
            }

            let norm = Self::normalize_winner(&v.raw_winner, v.swapped)?;
            match norm {
                "candidate" => cand_wins += 1,
                "baseline" => base_wins += 1,
                _ => ties += 1,
            }

            distinct_judges.insert(v.judge_id.clone());
            let pj = by_pair_judge
                .entry((v.pair_id.clone(), v.judge_id.clone()))
                .or_default();
            if v.swapped {
                pj.1.push(norm);
            } else {
                pj.0.push(norm);
            }
            by_pair_distinct
                .entry(v.pair_id.clone())
                .or_default()
                .entry(v.judge_id.clone())
                .or_insert(norm);
        }

        let mut repeated_pairs = 0usize;
        let mut position_flips = 0usize;
        for (orig, swapped) in by_pair_judge.values() {
            if let (Some(&o), Some(&s)) = (orig.first(), swapped.first()) {
                repeated_pairs += 1;
                if o != s {
                    position_flips += 1;
                }
            }
        }
        let position_flip_rate = if repeated_pairs > 0 {
            position_flips as f64 / repeated_pairs as f64
        } else {
            1.0
        };
        let position_bias_detected =
            repeated_pairs == 0 || position_flip_rate > rubric.max_position_flip_rate;

        let mut judge_pairs_total = 0usize;
        let mut judge_pairs_agreed = 0usize;
        for judge_map in by_pair_distinct.values() {
            let outcomes: Vec<&str> = judge_map.values().copied().collect();
            if outcomes.len() >= 2 {
                for i in 0..outcomes.len() {
                    for j in (i + 1)..outcomes.len() {
                        judge_pairs_total += 1;
                        if outcomes[i] == outcomes[j] {
                            judge_pairs_agreed += 1;
                        }
                    }
                }
            }
        }
        let inter_judge_agreement = if judge_pairs_total > 0 {
            judge_pairs_agreed as f64 / judge_pairs_total as f64
        } else {
            0.0
        };

        let decisive = cand_wins + base_wins;
        let candidate_win_rate = if decisive > 0 {
            cand_wins as f64 / decisive as f64
        } else {
            0.5
        };

        let sufficient_panel =
            distinct_judges.len() >= 2 && judge_pairs_total > 0 && repeated_pairs > 0;
        let accepted = sufficient_panel
            && cand_wins > base_wins
            && candidate_win_rate >= rubric.min_win_rate
            && inter_judge_agreement >= rubric.min_inter_judge_agreement
            && !position_bias_detected;

        let summary = format!(
            "Rubric '{}' pairwise panel: votes={}, judges={}, swapped_pairs={}, shared_judge_pairs={}, cand={}, base={}, ties={}, win_rate={:.3}, agreement={:.3}, pos_flip_rate={:.3}, bias={}, accepted={}",
            rubric.id,
            votes.len(),
            distinct_judges.len(),
            repeated_pairs,
            judge_pairs_total,
            cand_wins,
            base_wins,
            ties,
            candidate_win_rate,
            inter_judge_agreement,
            position_flip_rate,
            position_bias_detected,
            accepted
        );

        Ok(RubricPanelResult {
            id: new_judge_eval_id(),
            rubric_id: rubric.id.clone(),
            total_votes: votes.len(),
            candidate_wins: cand_wins,
            baseline_wins: base_wins,
            ties,
            candidate_win_rate,
            inter_judge_agreement,
            position_flip_rate,
            position_bias_detected,
            accepted,
            summary,
            created_at: Utc::now(),
        })
    }

    pub fn calibrate_judges_against_human(
        task_id: impl Into<String>,
        rubric_id: impl Into<String>,
        samples: &[HumanCalibrationSample],
        min_agreement: f64,
        min_kappa: f64,
    ) -> Result<JudgeCalibrationReport, RsiError> {
        if samples.is_empty() {
            return Err(RsiError::InvalidInput(
                "cannot calibrate judges on empty human sample set".to_string(),
            ));
        }

        let task_id_s = task_id.into();
        let rubric_id_s = rubric_id.into();
        let labels = ["candidate", "baseline", "tie"];
        let n = samples.len() as f64;
        let mut matches = 0usize;
        let mut h_counts = [0usize; 3];
        let mut j_counts = [0usize; 3];

        let label_idx = |s: &str| -> Result<usize, RsiError> {
            match s.trim().to_ascii_lowercase().as_str() {
                "candidate" => Ok(0),
                "baseline" => Ok(1),
                "tie" => Ok(2),
                other => Err(RsiError::InvalidInput(format!(
                    "invalid calibration label '{other}'"
                ))),
            }
        };

        for s in samples {
            let hi = label_idx(&s.human_winner)?;
            let ji = label_idx(&s.judge_winner)?;
            if hi == ji {
                matches += 1;
            }
            h_counts[hi] += 1;
            j_counts[ji] += 1;
        }

        let raw_agreement = matches as f64 / n;
        let distinct_human_classes = h_counts.iter().filter(|&&c| c > 0).count();
        let mut pe = 0.0_f64;
        for idx in 0..labels.len() {
            pe += (h_counts[idx] as f64 / n) * (j_counts[idx] as f64 / n);
        }
        let cohens_kappa = if distinct_human_classes < 2 || (1.0 - pe).abs() < 1e-12 {
            0.0
        } else {
            (raw_agreement - pe) / (1.0 - pe)
        };

        let calibration_valid = samples.len() >= 3
            && distinct_human_classes >= 2
            && raw_agreement >= min_agreement
            && cohens_kappa >= min_kappa;
        let summary = format!(
            "Human calibration for '{}' on '{}': n={}, agreement={:.3} (min={:.3}), kappa={:.3} (min={:.3}), valid={}",
            rubric_id_s,
            task_id_s,
            samples.len(),
            raw_agreement,
            min_agreement,
            cohens_kappa,
            min_kappa,
            calibration_valid
        );

        Ok(JudgeCalibrationReport {
            id: new_judge_eval_id(),
            task_id: task_id_s,
            rubric_id: rubric_id_s,
            sample_count: samples.len(),
            raw_agreement,
            cohens_kappa,
            calibration_valid,
            summary,
            created_at: Utc::now(),
        })
    }

    pub fn evaluate_proxy_calibration(
        task_id: impl Into<String>,
        records: &[ProxyOutcomeRecord],
        min_pearson_r: f64,
        min_sign_agreement: f64,
    ) -> Result<ProxyCalibrationReport, RsiError> {
        if records.is_empty() {
            return Err(RsiError::InvalidInput(
                "cannot evaluate proxy calibration with zero records".to_string(),
            ));
        }

        let task_id_s = task_id.into();
        let n = records.len() as f64;
        let mut sum_x = 0.0_f64;
        let mut sum_y = 0.0_f64;
        let mut abs_err_sum = 0.0_f64;
        let mut sign_matches = 0usize;

        for r in records {
            sum_x += r.proxy_gain;
            sum_y += r.real_world_gain;
            abs_err_sum += (r.proxy_gain - r.real_world_gain).abs();
            let same_sign = (r.proxy_gain > 0.0 && r.real_world_gain > 0.0)
                || (r.proxy_gain < 0.0 && r.real_world_gain < 0.0)
                || (r.proxy_gain == 0.0 && r.real_world_gain == 0.0);
            if same_sign {
                sign_matches += 1;
            }
        }

        let mean_x = sum_x / n;
        let mean_y = sum_y / n;
        let mut cov = 0.0_f64;
        let mut var_x = 0.0_f64;
        let mut var_y = 0.0_f64;
        for r in records {
            let dx = r.proxy_gain - mean_x;
            let dy = r.real_world_gain - mean_y;
            cov += dx * dy;
            var_x += dx * dx;
            var_y += dy * dy;
        }
        let pearson_r = if records.len() >= 2 && var_x > 1e-15 && var_y > 1e-15 {
            (cov / (var_x.sqrt() * var_y.sqrt())).clamp(-1.0, 1.0)
        } else {
            0.0
        };

        let sign_agreement = sign_matches as f64 / n;
        let mean_abs_error = abs_err_sum / n;
        let drift_detected = sign_agreement < min_sign_agreement
            || (records.len() >= 3 && pearson_r < min_pearson_r);

        let pending_note = if records.len() < 3 {
            ", pearson_pending_n3"
        } else {
            ""
        };
        let summary = format!(
            "Proxy calibration for '{}': n={}, pearson_r={:.3} (min={:.3}), sign_agreement={:.3} (min={:.3}), mae={:.4}, drift={}{pending_note}",
            task_id_s,
            records.len(),
            pearson_r,
            min_pearson_r,
            sign_agreement,
            min_sign_agreement,
            mean_abs_error,
            drift_detected
        );

        Ok(ProxyCalibrationReport {
            task_id: task_id_s,
            sample_count: records.len(),
            pearson_r,
            sign_agreement,
            mean_abs_error,
            drift_detected,
            summary,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsi_core::RubricCriterion;

    fn sample_rubric() -> RubricSpec {
        RubricSpec {
            id: "rubric_research".into(),
            title: "Industry Research Quality".into(),
            criteria: vec![RubricCriterion {
                id: "sourcing".into(),
                description: "Primary sources cited accurately".into(),
                weight: 1.0,
            }],
            min_win_rate: 0.6,
            min_inter_judge_agreement: 0.75,
            max_position_flip_rate: 0.0,
        }
    }

    #[test]
    fn rubric_enforces_judge_separation_and_position_bias() {
        let rub = sample_rubric();
        let self_judge = vec![PairwiseJudgeVote {
            pair_id: "p1".into(),
            judge_id: "agent-a".into(),
            judge_model: Some("model-x".into()),
            candidate_agent_id: "agent-a".into(),
            candidate_model: Some("model-y".into()),
            swapped: false,
            raw_winner: "first".into(),
            rationale: "bad".into(),
        }];
        assert!(matches!(
            RubricJudgeEngine::evaluate_pairwise_panel(&rub, &self_judge),
            Err(RsiError::IntegrityViolation(_))
        ));

        let same_model = vec![PairwiseJudgeVote {
            pair_id: "p1".into(),
            judge_id: "judge-1".into(),
            judge_model: Some("dsh-local-v1".into()),
            candidate_agent_id: "impl-1".into(),
            candidate_model: Some("dsh-local-v1".into()),
            swapped: false,
            raw_winner: "first".into(),
            rationale: "same model".into(),
        }];
        assert!(matches!(
            RubricJudgeEngine::evaluate_pairwise_panel(&rub, &same_model),
            Err(RsiError::IntegrityViolation(_))
        ));

        // Swapped order flip reveals position bias -> rejected even with majority candidate wins.
        let biased_votes = vec![
            PairwiseJudgeVote {
                pair_id: "p1".into(),
                judge_id: "judge-1".into(),
                judge_model: Some("judge-model".into()),
                candidate_agent_id: "cand-1".into(),
                candidate_model: Some("cand-model".into()),
                swapped: false,
                raw_winner: "first".into(), // -> candidate
                rationale: "".into(),
            },
            PairwiseJudgeVote {
                pair_id: "p1".into(),
                judge_id: "judge-1".into(),
                judge_model: Some("judge-model".into()),
                candidate_agent_id: "cand-1".into(),
                candidate_model: Some("cand-model".into()),
                swapped: true,
                raw_winner: "first".into(), // -> baseline (position bias!)
                rationale: "".into(),
            },
        ];
        let rep = RubricJudgeEngine::evaluate_pairwise_panel(&rub, &biased_votes).unwrap();
        assert!(rep.position_bias_detected);
        assert!(!rep.accepted);

        // Single vote from single judge without swap or 2nd judge must NOT be accepted.
        let single_vote = vec![PairwiseJudgeVote {
            pair_id: "p1".into(),
            judge_id: "judge-1".into(),
            judge_model: Some("judge-model".into()),
            candidate_agent_id: "cand-1".into(),
            candidate_model: Some("cand-model".into()),
            swapped: false,
            raw_winner: "first".into(),
            rationale: "".into(),
        }];
        let single_rep = RubricJudgeEngine::evaluate_pairwise_panel(&rub, &single_vote).unwrap();
        assert!(!single_rep.accepted);
        assert!((single_rep.inter_judge_agreement - 0.0).abs() < 1e-9);
    }

    #[test]
    fn calibration_and_proxy_drift_detect_divergence() {
        let valid_cal = RubricJudgeEngine::calibrate_judges_against_human(
            "TASK-002",
            "rubric_research",
            &[
                HumanCalibrationSample {
                    pair_id: "p1".into(),
                    human_winner: "candidate".into(),
                    judge_winner: "candidate".into(),
                },
                HumanCalibrationSample {
                    pair_id: "p2".into(),
                    human_winner: "baseline".into(),
                    judge_winner: "baseline".into(),
                },
                HumanCalibrationSample {
                    pair_id: "p3".into(),
                    human_winner: "candidate".into(),
                    judge_winner: "candidate".into(),
                },
                HumanCalibrationSample {
                    pair_id: "p4".into(),
                    human_winner: "baseline".into(),
                    judge_winner: "baseline".into(),
                },
            ],
            0.8,
            0.7,
        )
        .unwrap();
        assert!(valid_cal.calibration_valid);
        assert!((valid_cal.cohens_kappa - 1.0).abs() < 1e-9);

        // Single-class human labels (degenerate distribution) must NOT validate kappa = 1.0.
        let degenerate_cal = RubricJudgeEngine::calibrate_judges_against_human(
            "TASK-002",
            "rubric_research",
            &[
                HumanCalibrationSample {
                    pair_id: "d1".into(),
                    human_winner: "candidate".into(),
                    judge_winner: "candidate".into(),
                },
                HumanCalibrationSample {
                    pair_id: "d2".into(),
                    human_winner: "candidate".into(),
                    judge_winner: "candidate".into(),
                },
                HumanCalibrationSample {
                    pair_id: "d3".into(),
                    human_winner: "candidate".into(),
                    judge_winner: "candidate".into(),
                },
            ],
            0.8,
            0.5,
        )
        .unwrap();
        assert!(!degenerate_cal.calibration_valid);
        assert!((degenerate_cal.cohens_kappa - 0.0).abs() < 1e-9);

        let now = Utc::now();
        let drifted = RubricJudgeEngine::evaluate_proxy_calibration(
            "TASK-L2",
            &[
                ProxyOutcomeRecord {
                    id: "prx1".into(),
                    task_id: "TASK-L2".into(),
                    target_version_id: "v1".into(),
                    proxy_metric_name: "offline_ctr".into(),
                    proxy_gain: 0.25,
                    real_world_metric_name: "prod_rev".into(),
                    real_world_gain: -0.15,
                    observed_at: now,
                },
                ProxyOutcomeRecord {
                    id: "prx2".into(),
                    task_id: "TASK-L2".into(),
                    target_version_id: "v2".into(),
                    proxy_metric_name: "offline_ctr".into(),
                    proxy_gain: 0.30,
                    real_world_metric_name: "prod_rev".into(),
                    real_world_gain: -0.20,
                    observed_at: now,
                },
                ProxyOutcomeRecord {
                    id: "prx3".into(),
                    task_id: "TASK-L2".into(),
                    target_version_id: "v3".into(),
                    proxy_metric_name: "offline_ctr".into(),
                    proxy_gain: 0.40,
                    real_world_metric_name: "prod_rev".into(),
                    real_world_gain: -0.35,
                    observed_at: now,
                },
            ],
            0.5,
            0.7,
        )
        .unwrap();
        assert!(drifted.drift_detected);
        assert!(drifted.pearson_r < 0.0);
    }
}
