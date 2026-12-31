use chrono::Utc;
use rsi_core::id::{new_evaluation_id, sha256_hex};
use rsi_core::{
    EnvironmentSnapshot, Evaluation, EvaluationKind, EvaluationVerdict, MetricDirection,
    MetricSpec, ResourceUsage, RsiError,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExperimentMeasurement {
    pub version_id: String,
    pub content_sha256: String,
    pub input_manifest_sha256: Option<String>,
    pub build_ok: bool,
    pub correctness_ok: bool,
    pub holdout_ok: bool,
    pub passed_checks: Vec<String>,
    pub failed_checks: Vec<String>,
    pub primary_samples: Vec<f64>,
    pub primary_median: f64,
    pub primary_iqr: f64,
    pub per_case_medians: BTreeMap<String, f64>,
    pub constraint_values: BTreeMap<String, f64>,
    pub stats_method: String,
    pub environment: EnvironmentSnapshot,
    pub usage: ResourceUsage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExperimentComparisonSummary {
    pub baseline_median: f64,
    pub candidate_median: f64,
    pub relative_gain: f64,
    pub z_score: f64,
    pub p_value: f64,
    pub effective_alpha: f64,
    pub comparisons_adjusted: usize,
    pub hard_constraints_passed: bool,
    pub holdout_passed: bool,
    pub gain_confirmed: bool,
    pub regressions: Vec<String>,
    pub inconclusive_reasons: Vec<String>,
}

impl ExperimentComparisonSummary {
    pub fn outside_relative_cap(&self, cap: f64) -> bool {
        !cap.is_finite() || cap < 0.0 || !self.relative_gain.is_finite()
            || (self.baseline_median == 0.0 && self.candidate_median != 0.0)
            || self.relative_gain > cap
    }
}

pub struct EvaluationIntegrityGuard;

impl EvaluationIntegrityGuard {
    pub fn verify_artifact_digest(path: &Path, expected_sha256: &str) -> Result<String, RsiError> {
        let bytes = std::fs::read(path).map_err(|e| {
            RsiError::IntegrityViolation(format!(
                "read evaluated artifact '{}': {e}",
                path.display()
            ))
        })?;
        let actual = sha256_hex(&bytes);
        if actual != expected_sha256 {
            return Err(RsiError::IntegrityViolation(format!(
                "artifact '{}' checksum mismatch: expected {}, got {}",
                path.display(),
                expected_sha256,
                actual
            )));
        }
        Ok(actual)
    }

    pub fn verify_manifest_match(
        baseline_manifest: Option<&str>,
        candidate_manifest: Option<&str>,
    ) -> Result<(), RsiError> {
        if let (Some(b), Some(c)) = (baseline_manifest, candidate_manifest) {
            if b != c {
                return Err(RsiError::AcceptanceRejected(format!(
                    "input manifest mismatch between baseline ({b}) and candidate ({c})"
                )));
            }
        }
        Ok(())
    }
}

pub struct ExperimentEngine;

impl ExperimentEngine {
    /// A zero floor disables only the percentage cutoff. A tie is never progress.
    pub fn meets_gain_requirement(base: f64, candidate: f64, direction: MetricDirection, floor: f64) -> bool {
        if !base.is_finite() || !candidate.is_finite() || !floor.is_finite() || floor < 0.0 {
            return false;
        }
        let delta = match direction {
            MetricDirection::LowerIsBetter => base - candidate,
            MetricDirection::HigherIsBetter => candidate - base,
        };
        delta.is_finite() && delta > 0.0
            && (floor == 0.0 || (base != 0.0 && delta / base.abs() >= floor))
    }

    pub fn compute_median_and_iqr_f64(samples: &[f64]) -> (f64, f64) {
        let mut sorted: Vec<f64> = samples.iter().copied().filter(|v| v.is_finite()).collect();
        if sorted.is_empty() {
            return (0.0, 0.0);
        }
        sorted.sort_by(|a, b| a.total_cmp(b));
        let median_of = |slice: &[f64]| -> f64 {
            let n = slice.len();
            if n == 0 {
                0.0
            } else if n % 2 == 1 {
                slice[n / 2]
            } else {
                (slice[n / 2 - 1] + slice[n / 2]) / 2.0
            }
        };
        let med = median_of(&sorted);
        let n = sorted.len();
        if n < 4 {
            return (med, sorted[n - 1] - sorted[0]);
        }
        let mid = n / 2;
        let lower = &sorted[..mid];
        let upper = if n.is_multiple_of(2) {
            &sorted[mid..]
        } else {
            &sorted[mid + 1..]
        };
        let iqr = (median_of(upper) - median_of(lower)).max(0.0);
        (med, iqr)
    }

    /// Standard normal upper-tail p-value P(Z >= z) using Abramowitz & Stegun erfc approximation.
    pub fn normal_one_sided_p_value(z: f64) -> f64 {
        fn erfc_pos(x: f64) -> f64 {
            let t = 1.0 / (1.0 + 0.3275911 * x);
            let poly = t
                * (0.254829592
                    + t * (-0.284496736
                        + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
            (poly * (-x * x).exp()).clamp(0.0, 2.0)
        }
        if !z.is_finite() {
            return 1.0;
        }
        let x = z.abs() / std::f64::consts::SQRT_2;
        if z >= 0.0 {
            (0.5 * erfc_pos(x)).clamp(0.0, 1.0)
        } else {
            (1.0 - 0.5 * erfc_pos(x)).clamp(0.0, 1.0)
        }
    }

    /// Two-sample Mann-Whitney U test returning `(significant, z_score, one_sided_p_value)`
    /// where positive `z_score` indicates candidate outperformed baseline in `direction`.
    pub fn mann_whitney_u_significant(
        baseline: &[f64],
        candidate: &[f64],
        direction: MetricDirection,
        effective_alpha: f64,
    ) -> (bool, f64, f64) {
        let n1 = baseline.len();
        let n2 = candidate.len();
        if n1 == 0 || n2 == 0 {
            return (false, 0.0, 1.0);
        }
        if baseline.iter().any(|v| !v.is_finite()) || candidate.iter().any(|v| !v.is_finite()) {
            return (false, 0.0, 1.0);
        }

        // Pair (value, is_candidate)
        let mut combined: Vec<(f64, bool)> = Vec::with_capacity(n1 + n2);
        for &b in baseline {
            combined.push((b, false));
        }
        for &c in candidate {
            combined.push((c, true));
        }
        combined.sort_by(|a, b| a.0.total_cmp(&b.0));

        let total_n = (n1 + n2) as f64;
        let mut sum_ranks_cand = 0.0_f64;
        let mut tie_term = 0.0_f64;
        let mut i = 0usize;
        while i < combined.len() {
            let mut j = i + 1;
            while j < combined.len() && combined[j].0.total_cmp(&combined[i].0).is_eq() {
                j += 1;
            }
            let group_size = (j - i) as f64;
            let avg_rank = ((i + 1) + j) as f64 / 2.0;
            for item in &combined[i..j] {
                if item.1 {
                    sum_ranks_cand += avg_rank;
                }
            }
            if j - i > 1 {
                tie_term += group_size * group_size * group_size - group_size;
            }
            i = j;
        }

        let u_cand_low = sum_ranks_cand - (n2 * (n2 + 1)) as f64 / 2.0;
        let u_favored = match direction {
            MetricDirection::LowerIsBetter => (n1 * n2) as f64 - u_cand_low,
            MetricDirection::HigherIsBetter => u_cand_low,
        };
        let mu = (n1 * n2) as f64 / 2.0;
        let variance_factor = (total_n + 1.0) - tie_term / (total_n * (total_n - 1.0));
        let sigma = ((n1 * n2) as f64 * variance_factor.max(0.0) / 12.0).sqrt();
        if sigma <= 0.0 {
            return (false, 0.0, 1.0);
        }
        let z = (u_favored - mu) / sigma;
        let p_val = Self::normal_one_sided_p_value(z);
        let alpha = effective_alpha.clamp(1e-9, 0.5);

        let strictly_better = match direction {
            MetricDirection::LowerIsBetter => {
                let cand_max = candidate.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let base_min = baseline.iter().copied().fold(f64::INFINITY, f64::min);
                cand_max < base_min
            }
            MetricDirection::HigherIsBetter => {
                let cand_min = candidate.iter().copied().fold(f64::INFINITY, f64::min);
                let base_max = baseline.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                cand_min > base_max
            }
        };

        let sig = if n1 >= 4 && n2 >= 4 {
            p_val <= alpha && z > 0.0
        } else {
            strictly_better && z > 0.0 && alpha >= 0.01
        };
        (sig, z, p_val)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_target_comparison(
        task_id: impl Into<String>,
        work_item_id: impl Into<String>,
        goal_rev_id: impl Into<String>,
        eval_policy_rev_id: impl Into<String>,
        evaluator_id: impl Into<String>,
        domain_pack_id: impl Into<String>,
        benchmark_suite: impl Into<String>,
        metric_spec: &MetricSpec,
        baseline: &ExperimentMeasurement,
        candidate: &ExperimentMeasurement,
        evidence_ids: Vec<String>,
        require_measurable_gain: bool,
        num_comparisons_for_correction: usize,
    ) -> (Evaluation, ExperimentComparisonSummary) {
        let mut regressions = Vec::new();
        let mut inconclusive_reasons = Vec::new();
        let mut hard_constraints_passed = true;
        let holdout_passed = candidate.holdout_ok && baseline.holdout_ok;

        if !(baseline.build_ok && baseline.correctness_ok && baseline.holdout_ok) {
            regressions.push(format!(
                "baseline measurement invalid (build_ok={}, correctness_ok={}, holdout_ok={})",
                baseline.build_ok, baseline.correctness_ok, baseline.holdout_ok
            ));
        }
        if !candidate.build_ok {
            regressions.push("candidate build/materialize failed".to_string());
        }
        if !candidate.correctness_ok || !candidate.failed_checks.is_empty() {
            regressions.push(format!(
                "candidate correctness check failed (correctness_ok={}, failed={:?})",
                candidate.correctness_ok, candidate.failed_checks
            ));
        }
        if !candidate.holdout_ok {
            regressions.push("candidate holdout check failed".to_string());
        }

        if let (Some(bm), Some(cm)) = (
            baseline.input_manifest_sha256.as_deref(),
            candidate.input_manifest_sha256.as_deref(),
        ) {
            if bm != cm {
                regressions.push(format!(
                    "input manifest mismatch: candidate '{}' != baseline '{}'",
                    cm, bm
                ));
            }
        }

        if !baseline.passed_checks.is_empty() {
            let cand_set: HashSet<&str> =
                candidate.passed_checks.iter().map(String::as_str).collect();
            for req_check in &baseline.passed_checks {
                if !cand_set.contains(req_check.as_str()) {
                    regressions.push(format!(
                        "regression: baseline check '{req_check}' missing or failed in candidate"
                    ));
                }
            }
        }

        for con in &metric_spec.hard_constraints {
            match candidate.constraint_values.get(&con.metric_name) {
                None => {
                    hard_constraints_passed = false;
                    regressions.push(format!(
                        "missing required constraint metric '{}' ({})",
                        con.metric_name, con.name
                    ));
                }
                Some(&val) if !val.is_finite() => {
                    hard_constraints_passed = false;
                    regressions.push(format!(
                        "non-finite value for constraint '{}' ({})",
                        con.metric_name, con.name
                    ));
                }
                Some(&val) => {
                    let ok = match con.direction {
                        MetricDirection::LowerIsBetter => val <= con.limit,
                        MetricDirection::HigherIsBetter => val >= con.limit,
                    };
                    if !ok {
                        hard_constraints_passed = false;
                        regressions.push(format!(
                            "constraint '{}' ({}) violated: {:.6}{} vs limit {:.6}{}",
                            con.name, con.metric_name, val, con.unit, con.limit, con.unit
                        ));
                    }
                }
            }
        }

        if baseline.primary_samples.len() < metric_spec.min_samples.max(3) {
            inconclusive_reasons.push(format!(
                "baseline samples ({}) below required min_samples ({})",
                baseline.primary_samples.len(),
                metric_spec.min_samples.max(3)
            ));
        }
        if candidate.primary_samples.len() < metric_spec.min_samples.max(3) {
            inconclusive_reasons.push(format!(
                "candidate samples ({}) below required min_samples ({})",
                candidate.primary_samples.len(),
                metric_spec.min_samples.max(3)
            ));
        }
        if baseline.primary_samples.iter().any(|v| !v.is_finite())
            || candidate.primary_samples.iter().any(|v| !v.is_finite())
        {
            regressions.push("non-finite primary metric sample detected".to_string());
        }
        if !baseline.stats_method.is_empty()
            && !candidate.stats_method.is_empty()
            && baseline.stats_method != candidate.stats_method
        {
            inconclusive_reasons.push(format!(
                "stats method '{}' differs from baseline '{}'",
                candidate.stats_method, baseline.stats_method
            ));
        }
        if evidence_ids.is_empty() {
            inconclusive_reasons.push("missing observed evidence references".to_string());
        }

        let base_med = baseline.primary_median;
        let cand_med = candidate.primary_median;
        // A missing sample series has a zero median placeholder in the legacy
        // schema. It cannot establish a 100% speedup or a measured regression.
        let missing_series =
            baseline.primary_samples.is_empty() || candidate.primary_samples.is_empty();
        let relative_gain = if missing_series
            || !base_med.is_finite()
            || !cand_med.is_finite()
            || base_med == 0.0
        {
            0.0
        } else {
            match metric_spec.direction {
                MetricDirection::LowerIsBetter => (base_med - cand_med) / base_med.abs(),
                MetricDirection::HigherIsBetter => (cand_med - base_med) / base_med.abs(),
            }
        };

        let comparisons_adjusted = num_comparisons_for_correction.max(1);
        let effective_alpha = (metric_spec.alpha / comparisons_adjusted as f64).clamp(1e-6, 0.25);
        let (stat_sig, z_score, p_value) = Self::mann_whitney_u_significant(
            &baseline.primary_samples,
            &candidate.primary_samples,
            metric_spec.direction,
            effective_alpha,
        );

        let same_content = candidate.content_sha256.is_empty()
            || candidate.content_sha256 == baseline.content_sha256;
        let min_gain = metric_spec.min_relative_gain;
        let improved = Self::meets_gain_requirement(
            base_med, cand_med, metric_spec.direction, min_gain,
        );

        let gain_confirmed = regressions.is_empty()
            && inconclusive_reasons.is_empty()
            && !same_content
            && improved
            && stat_sig;

        if missing_series {
            inconclusive_reasons.push("relative gain unavailable: missing primary samples".into());
        } else if require_measurable_gain {
            if same_content {
                regressions
                    .push("candidate artifact checksum matches baseline (no change)".to_string());
            } else if !improved {
                regressions.push(format!(
                    "metric '{}' showed no required gain ({:.4}{} vs baseline {:.4}{}, rel_gain={:.4}, min_rel_gain={:.4})",
                    metric_spec.primary_metric_name,
                    cand_med,
                    metric_spec.unit,
                    base_med,
                    metric_spec.unit,
                    relative_gain,
                    min_gain
                ));
            } else if !stat_sig {
                regressions.push(format!(
                    "metric gain not statistically significant after multiple-comparison correction (z={z_score:.2}, p={p_value:.4}, effective_alpha={effective_alpha:.4}, m={comparisons_adjusted})"
                ));
            }
        }

        let regressions_detected = !regressions.is_empty();
        let verdict = if regressions_detected {
            EvaluationVerdict::Rejected
        } else if !inconclusive_reasons.is_empty() {
            EvaluationVerdict::Inconclusive
        } else {
            EvaluationVerdict::Accepted
        };

        let mut all_reasons = regressions.clone();
        all_reasons.extend(inconclusive_reasons.clone());
        let pack_id = domain_pack_id.into();
        let suite = benchmark_suite.into();
        let rationale = if !all_reasons.is_empty() {
            format!(
                "[{pack_id}] {} -> {} ({verdict:?}): {}",
                baseline.version_id,
                candidate.version_id,
                all_reasons.join("; ")
            )
        } else if base_med == 0.0 {
            format!("[{pack_id}] {verdict:?}: baseline=0, absolute change={cand_med}, relative gain undefined, p={p_value}")
        } else {
            format!(
                "[{pack_id}] {} -> {} passed ({}={:.4}{} vs {:.4}{}, rel_gain={:.2}%, p={:.4}, m={})",
                baseline.version_id,
                candidate.version_id,
                metric_spec.primary_metric_name,
                cand_med,
                metric_spec.unit,
                base_med,
                metric_spec.unit,
                relative_gain * 100.0,
                p_value,
                comparisons_adjusted
            )
        };

        let eval = Evaluation {
            id: new_evaluation_id(),
            task_id: task_id.into(),
            work_item_id: work_item_id.into(),
            goal_rev_id: goal_rev_id.into(),
            eval_policy_rev_id: eval_policy_rev_id.into(),
            evaluator_id: evaluator_id.into(),
            producer_agent_id: None,
            kind: EvaluationKind::TargetComparison {
                domain_pack_id: pack_id.clone(),
                baseline_version_id: baseline.version_id.clone(),
                candidate_version_id: candidate.version_id.clone(),
                metric_name: metric_spec.primary_metric_name.clone(),
                benchmark_suite: suite.clone(),
                regressions_detected,
                gain_confirmed,
            },
            artifact_ids: vec![],
            evidence_ids,
            verdict,
            coverage_scope: format!(
                "{pack_id}:{}->{} ({suite})",
                baseline.version_id, candidate.version_id
            ),
            limitations: vec![],
            rationale,
            reused_from_eval_id: None,
            created_at: Utc::now(),
        };

        let summary = ExperimentComparisonSummary {
            baseline_median: base_med,
            candidate_median: cand_med,
            relative_gain,
            z_score,
            p_value,
            effective_alpha,
            comparisons_adjusted,
            hard_constraints_passed,
            holdout_passed,
            gain_confirmed,
            regressions,
            inconclusive_reasons,
        };
        (eval, summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsi_core::ConstraintSpec;

    fn mk_measurement(
        id: &str,
        sha: &str,
        samples: Vec<f64>,
        checks: Vec<&str>,
        err: f64,
    ) -> ExperimentMeasurement {
        let (med, iqr) = ExperimentEngine::compute_median_and_iqr_f64(&samples);
        ExperimentMeasurement {
            version_id: id.into(),
            content_sha256: sha.into(),
            input_manifest_sha256: Some("manifest_1".into()),
            build_ok: true,
            correctness_ok: true,
            holdout_ok: true,
            passed_checks: checks.into_iter().map(String::from).collect(),
            failed_checks: vec![],
            primary_samples: samples,
            primary_median: med,
            primary_iqr: iqr,
            per_case_medians: BTreeMap::new(),
            constraint_values: BTreeMap::from([("max_abs_error".into(), err)]),
            stats_method: "interleaved_abba_n10".into(),
            environment: EnvironmentSnapshot {
                os: std::env::consts::OS.to_string(),
                runtime_release_id: "V0".into(),
                provider_id: "eval".into(),
                provider_version: None,
                model_version: None,
                workspace_ref: None,
                extra: BTreeMap::new(),
            },
            usage: ResourceUsage::default(),
        }
    }

    fn rmsnorm_spec() -> MetricSpec {
        MetricSpec {
            primary_metric_name: "latency_ms".into(),
            unit: "ms".into(),
            direction: MetricDirection::LowerIsBetter,
            min_relative_gain: 0.05,
            min_samples: 6,
            alpha: 0.05,
            hard_constraints: vec![ConstraintSpec {
                name: "accuracy".into(),
                metric_name: "max_abs_error".into(),
                unit: "".into(),
                direction: MetricDirection::LowerIsBetter,
                limit: 1e-4,
            }],
        }
    }

    #[test]
    fn missing_sample_series_cannot_be_a_speedup() {
        let base = mk_measurement("a", "a", vec![10.0; 10], vec!["s"], 0.0);
        let mut cand = mk_measurement("b", "b", vec![], vec!["s"], 0.0);
        cand.correctness_ok = false;
        for (a, b) in [(&base, &cand), (&cand, &base)] {
            let (eval, cmp) = ExperimentEngine::evaluate_target_comparison(
                "T", "w", "g", "p", "e", "pack", "suite", &rmsnorm_spec(),
                a, b, vec!["e".into()], true, 1,
            );
            assert_eq!(eval.verdict, EvaluationVerdict::Rejected);
            assert!(eval.rationale.contains("relative gain unavailable"));
            assert_eq!(cmp.relative_gain, 0.0);
            assert!(!cmp.gain_confirmed);
        }
    }

    #[test]
    fn zero_floor_preserves_evidence_and_direction() {
        let hi = MetricDirection::HigherIsBetter;
        assert!(ExperimentEngine::meets_gain_requirement(0.0, 0.1, hi, 0.0));
        assert!(!ExperimentEngine::meets_gain_requirement(0.0, 0.1, hi, 0.05));
        assert!(!ExperimentEngine::meets_gain_requirement(1.0, 1.0, hi, 0.0));
        assert!(!ExperimentEngine::meets_gain_requirement(1.0, 0.9, hi, 0.0));
        for invalid in [-0.01, f64::NAN, f64::INFINITY] {
            assert!(!ExperimentEngine::meets_gain_requirement(1.0, 2.0, hi, invalid));
        }
        let mut spec = rmsnorm_spec();
        let base = mk_measurement("a", "a", vec![10.0; 10], vec!["s"], 0.0);
        for (floor, ms, sha, error, accepted) in [
            (0.0, 9.999999, "b", 0.0, true),
            (0.05, 9.999999, "b", 0.0, false),
            (0.0, 10.0, "b", 0.0, false),
            (0.0, 10.1, "b", 0.0, false),
            (0.0, 9.9, "a", 0.0, false),
            (0.0, 9.9, "b", 1.0, false),
        ] {
            spec.min_relative_gain = floor;
            let cand = mk_measurement("b", sha, vec![ms; 10], vec!["s"], error);
            let (_, comparison) = ExperimentEngine::evaluate_target_comparison(
                "T", "w", "g", "p", "e", "pack", "suite", &spec,
                &base, &cand, vec!["e".into()], true, 1,
            );
            assert_eq!(comparison.gain_confirmed, accepted, "{comparison:?}");
            let mut zero = comparison.clone();
            zero.baseline_median = 0.0;
            zero.relative_gain = 0.0;
            assert!(zero.outside_relative_cap(0.5));
        }
    }

    #[test]
    fn higher_is_better_and_bonferroni_correction_work() {
        let spec_hi = MetricSpec {
            primary_metric_name: "throughput_rps".into(),
            unit: "rps".into(),
            direction: MetricDirection::HigherIsBetter,
            min_relative_gain: 0.10,
            min_samples: 6,
            alpha: 0.05,
            hard_constraints: vec![],
        };
        let b = mk_measurement(
            "t0",
            "sha0",
            vec![100.0, 102.0, 99.0, 101.0, 100.0, 98.0],
            vec!["s1"],
            0.0,
        );
        let c = mk_measurement(
            "t1",
            "sha1",
            vec![125.0, 127.0, 124.0, 126.0, 123.0, 128.0],
            vec!["s1"],
            0.0,
        );
        let (ev1, s1) = ExperimentEngine::evaluate_target_comparison(
            "T",
            "w1",
            "g1",
            "p1",
            "e1",
            "pack",
            "suite",
            &spec_hi,
            &b,
            &c,
            vec!["ev1".into()],
            true,
            1,
        );
        assert_eq!(ev1.verdict, EvaluationVerdict::Accepted);
        assert!(s1.gain_confirmed);

        // Borderline small-gap n=6 samples (p ~= 0.027) pass at m=1 (alpha=0.05), fail under Bonferroni m=50 (alpha=0.001).
        let (sig_m1, _, _) = ExperimentEngine::mann_whitney_u_significant(
            &[10.0, 11.0, 12.0, 13.0, 14.0, 15.0],
            &[7.0, 8.0, 9.0, 10.5, 11.5, 12.5],
            MetricDirection::LowerIsBetter,
            0.05,
        );
        let (sig_m50, _, _) = ExperimentEngine::mann_whitney_u_significant(
            &[10.0, 11.0, 12.0, 13.0, 14.0, 15.0],
            &[7.0, 8.0, 9.0, 10.5, 11.5, 12.5],
            MetricDirection::LowerIsBetter,
            0.05 / 50.0,
        );
        assert!(sig_m1);
        assert!(!sig_m50);
    }

    #[test]
    fn constraint_manifest_and_check_regressions_reject_faster_bad_candidates() {
        let spec = rmsnorm_spec();
        let b = mk_measurement("o0", "sha0", vec![10.0; 6], vec!["s_vis", "s_hold"], 1e-6);

        // Faster but violates error tolerance -> rejected!
        let c_err = mk_measurement("o1", "sha1", vec![5.0; 6], vec!["s_vis", "s_hold"], 1e-2);
        let (ev_err, s_err) = ExperimentEngine::evaluate_target_comparison(
            "T",
            "w1",
            "g1",
            "p1",
            "e1",
            "op",
            "suite",
            &spec,
            &b,
            &c_err,
            vec!["ev1".into()],
            true,
            1,
        );
        assert_eq!(ev_err.verdict, EvaluationVerdict::Rejected);
        assert!(!s_err.hard_constraints_passed);
        assert!(!s_err.gain_confirmed);

        // Dropped holdout check -> rejected!
        let c_drop = mk_measurement("o2", "sha2", vec![5.0; 6], vec!["s_vis"], 1e-6);
        let (ev_drop, _) = ExperimentEngine::evaluate_target_comparison(
            "T",
            "w1",
            "g1",
            "p1",
            "e1",
            "op",
            "suite",
            &spec,
            &b,
            &c_drop,
            vec!["ev1".into()],
            true,
            1,
        );
        assert_eq!(ev_drop.verdict, EvaluationVerdict::Rejected);
        assert!(ev_drop.rationale.contains("s_hold"));
    }
}
