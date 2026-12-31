use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use rsi_core::id::sha256_hex;
use rsi_core::{ConstraintSpec, MetricDirection, MetricSpec, RsiError, TargetVersion};
use rsi_evaluation::{EvaluationIntegrityGuard, ReleaseBenchmarkMetrics};

use crate::upgrade::{
    measure_worktree_suite, measure_worktree_suite_internal, run_interleaved_ab_bench,
    run_std_cmd_with_timeout, CandidateEvalSpec,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainEvalOutcome {
    pub primary_metric_name: String,
    pub primary_samples: Vec<f64>,
    pub secondary_metrics: BTreeMap<String, f64>,
    pub constraints_passed: bool,
    pub constraint_details: BTreeMap<String, bool>,
    pub holdout_passed: bool,
    pub evaluator_sha256: String,
    pub manifest_sha256: String,
    pub execution_mode: String,
    pub raw_log: Vec<u8>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainComparisonOutcome {
    pub baseline: DomainEvalOutcome,
    pub candidate: DomainEvalOutcome,
    pub interleaved_abba: bool,
}

pub trait DomainPack: Send + Sync {
    fn domain_id(&self) -> &str;
    fn target_type(&self) -> &str;
    fn primary_metric(&self) -> MetricSpec;
    fn constraints(&self) -> Vec<ConstraintSpec>;
    fn manifest_digest(&self) -> String;

    fn evaluate_version(
        &self,
        version: &TargetVersion,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainEvalOutcome, RsiError>;

    fn compare_versions(
        &self,
        baseline: &TargetVersion,
        candidate: &TargetVersion,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainComparisonOutcome, RsiError> {
        let base_out = self.evaluate_version(baseline, eval_dir, samples)?;
        let cand_out = self.evaluate_version(candidate, eval_dir, samples)?;
        Ok(DomainComparisonOutcome {
            baseline: base_out,
            candidate: cand_out,
            interleaved_abba: false,
        })
    }
}

const FROZEN_RMSNORM_EVALUATOR_PY: &str = r#"import argparse
import importlib.util
import json
import math
import sys
import time
import tracemalloc


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_inputs(rows, cols, seed):
    x = []
    for r in range(rows):
        row = []
        for c in range(cols):
            val = math.sin((r + 1) * 0.37 + (c + 1) * 0.13 + seed * 0.01) * 1.5
            row.append(val)
        x.append(row)
    w = [0.75 + 0.5 * math.cos((c + 1) * 0.19 + seed * 0.03) for c in range(cols)]
    return x, w


def ref_rmsnorm(x, weight, eps=1e-6):
    out = []
    for row in x:
        n = len(row)
        ms = sum(v * v for v in row) / n
        inv = 1.0 / math.sqrt(ms + eps)
        out.append([v * inv * w for v, w in zip(row, weight)])
    return out


def verify_and_measure_mem(mod, shapes, seed, max_err_limit, mem_limit):
    max_err = 0.0
    peak_mem = 0
    for rows, cols in shapes:
        x, w = make_inputs(rows, cols, seed + rows * 7 + cols)
        ref = ref_rmsnorm(x, w)
        tracemalloc.start()
        out = mod.rmsnorm(x, w)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        if peak > peak_mem:
            peak_mem = peak
        if not isinstance(out, (list, tuple)) or len(out) != rows:
            return False, float("inf"), peak_mem, f"shape mismatch rows={rows} got={len(out) if hasattr(out, '__len__') else 'non-seq'}"
        for r in range(rows):
            orow = out[r]
            if not isinstance(orow, (list, tuple)) or len(orow) != cols:
                return False, float("inf"), peak_mem, f"row {r} col mismatch"
            rref = ref[r]
            for c in range(cols):
                val = orow[c]
                if not isinstance(val, (int, float)) or not math.isfinite(val):
                    return False, float("inf"), peak_mem, f"non-finite output at ({r},{c})"
                err = abs(float(val) - rref[c])
                if err > max_err:
                    max_err = err
    ok = (max_err <= max_err_limit) and (peak_mem <= mem_limit)
    reason = f"max_abs_err={max_err:.3e}, peak_mem_bytes={peak_mem}"
    return ok, max_err, peak_mem, reason


def make_cases_with_refs(shapes, seed):
    cases = []
    for rows, cols in shapes:
        x, w = make_inputs(rows, cols, seed + rows * 7 + cols)
        ref = ref_rmsnorm(x, w)
        cases.append((x, w, ref))
    return cases


def run_pass_time_ms(mod, cases, max_err_limit):
    outs = []
    t0 = time.perf_counter_ns()
    for x, w, _ref in cases:
        outs.append(mod.rmsnorm(x, w))
    t1 = time.perf_counter_ns()
    timed_ok = True
    for out, (_x, _w, ref) in zip(outs, cases):
        if not isinstance(out, (list, tuple)) or len(out) != len(ref):
            timed_ok = False
            break
        for r_idx, orow in enumerate(out):
            if not isinstance(orow, (list, tuple)) or len(orow) != len(ref[r_idx]):
                timed_ok = False
                break
            rref = ref[r_idx]
            for c_idx, val in enumerate(orow):
                if (
                    not isinstance(val, (int, float))
                    or not math.isfinite(val)
                    or abs(float(val) - rref[c_idx]) > max_err_limit
                ):
                    timed_ok = False
                    break
            if not timed_ok:
                break
        if not timed_ok:
            break
    return (t1 - t0) / 1e6, timed_ok


def median_val(xs):
    s = sorted(xs)
    return s[len(s) // 2] if s else 0.0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", required=True, choices=["single", "abba"])
    p.add_argument("--cand", required=True)
    p.add_argument("--base")
    p.add_argument("--samples", type=int, default=7)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--visible", required=True)
    p.add_argument("--holdout", required=True)
    p.add_argument("--max-err", type=float, default=1e-5)
    p.add_argument("--mem-limit", type=int, default=16 * 1024 * 1024)
    args = p.parse_args()

    vis_shapes = json.loads(args.visible)
    hold_shapes = json.loads(args.holdout)

    cand_mod = load_module("cand_op", args.cand)
    vis_ok, vis_err, vis_mem, vis_msg = verify_and_measure_mem(
        cand_mod, vis_shapes, args.seed, args.max_err, args.mem_limit
    )
    hold_ok, hold_err, hold_mem, hold_msg = verify_and_measure_mem(
        cand_mod, hold_shapes, args.seed + 1000, args.max_err, args.mem_limit
    )

    vis_cases = make_cases_with_refs(vis_shapes, args.seed)
    hold_cases = make_cases_with_refs(hold_shapes, args.seed + 1000)

    def safe_run(mod, cases, ok_flag):
        if not ok_flag:
            return 1e9, False
        return run_pass_time_ms(mod, cases, args.max_err)

    def shape_timings(mod, cases, ok_flag):
        res = []
        for c in cases:
            dt, _ = safe_run(mod, [c], ok_flag)
            res.append(dt)
        return res

    if args.mode == "single":
        if vis_ok and vis_cases:
            _ = run_pass_time_ms(cand_mod, vis_cases[:1], args.max_err)
        cand_samples = []
        hold_samples = []
        timed_ok = True
        for _ in range(max(1, args.samples)):
            dt_v, ok_v = safe_run(cand_mod, vis_cases, vis_ok)
            dt_h, ok_h = safe_run(cand_mod, hold_cases, hold_ok)
            cand_samples.append(dt_v)
            hold_samples.append(dt_h)
            timed_ok = timed_ok and ok_v and ok_h
        vis_per = shape_timings(cand_mod, vis_cases, vis_ok)
        hold_per = shape_timings(cand_mod, hold_cases, hold_ok)
        print(json.dumps({
            "mode": "single",
            "cand": {
                "samples_ms": cand_samples,
                "holdout_samples_ms": hold_samples,
                "holdout_median_ms": median_val(hold_samples),
                "vis_per_shape_ms": vis_per,
                "hold_per_shape_ms": hold_per,
                "visible_ok": vis_ok,
                "holdout_ok": hold_ok,
                "timed_output_ok": timed_ok,
                "max_abs_err": max(vis_err, hold_err) if math.isfinite(vis_err) and math.isfinite(hold_err) else 1e30,
                "peak_memory_bytes": max(vis_mem, hold_mem),
                "message": f"vis=({vis_msg}); hold=({hold_msg})",
            }
        }))
        return

    base_mod = load_module("base_op", args.base)
    b_vis_ok, b_vis_err, b_vis_mem, b_vis_msg = verify_and_measure_mem(
        base_mod, vis_shapes, args.seed, args.max_err, args.mem_limit
    )
    b_hold_ok, b_hold_err, b_hold_mem, b_hold_msg = verify_and_measure_mem(
        base_mod, hold_shapes, args.seed + 1000, args.max_err, args.mem_limit
    )

    if b_vis_ok and vis_cases:
        _ = run_pass_time_ms(base_mod, vis_cases[:1], args.max_err)
    if vis_ok and vis_cases:
        _ = run_pass_time_ms(cand_mod, vis_cases[:1], args.max_err)

    base_samples = []
    cand_samples = []
    base_hold_samples = []
    cand_hold_samples = []
    b_timed_ok = True
    c_timed_ok = True
    for i in range(max(1, args.samples)):
        if i % 4 in (0, 3):
            bv, bv_ok = safe_run(base_mod, vis_cases, b_vis_ok)
            cv, cv_ok = safe_run(cand_mod, vis_cases, vis_ok)
            bh, bh_ok = safe_run(base_mod, hold_cases, b_hold_ok)
            ch, ch_ok = safe_run(cand_mod, hold_cases, hold_ok)
        else:
            cv, cv_ok = safe_run(cand_mod, vis_cases, vis_ok)
            bv, bv_ok = safe_run(base_mod, vis_cases, b_vis_ok)
            ch, ch_ok = safe_run(cand_mod, hold_cases, hold_ok)
            bh, bh_ok = safe_run(base_mod, hold_cases, b_hold_ok)
        base_samples.append(bv)
        cand_samples.append(cv)
        base_hold_samples.append(bh)
        cand_hold_samples.append(ch)
        b_timed_ok = b_timed_ok and bv_ok and bh_ok
        c_timed_ok = c_timed_ok and cv_ok and ch_ok

    print(json.dumps({
        "mode": "abba",
        "base": {
            "samples_ms": base_samples,
            "holdout_samples_ms": base_hold_samples,
            "holdout_median_ms": median_val(base_hold_samples),
            "vis_per_shape_ms": shape_timings(base_mod, vis_cases, b_vis_ok),
            "hold_per_shape_ms": shape_timings(base_mod, hold_cases, b_hold_ok),
            "visible_ok": b_vis_ok,
            "holdout_ok": b_hold_ok,
            "timed_output_ok": b_timed_ok,
            "max_abs_err": max(b_vis_err, b_hold_err) if math.isfinite(b_vis_err) and math.isfinite(b_hold_err) else 1e30,
            "peak_memory_bytes": max(b_vis_mem, b_hold_mem),
            "message": f"vis=({b_vis_msg}); hold=({b_hold_msg})",
        },
        "cand": {
            "samples_ms": cand_samples,
            "holdout_samples_ms": cand_hold_samples,
            "holdout_median_ms": median_val(cand_hold_samples),
            "vis_per_shape_ms": shape_timings(cand_mod, vis_cases, vis_ok),
            "hold_per_shape_ms": shape_timings(cand_mod, hold_cases, hold_ok),
            "visible_ok": vis_ok,
            "holdout_ok": hold_ok,
            "timed_output_ok": c_timed_ok,
            "max_abs_err": max(vis_err, hold_err) if math.isfinite(vis_err) and math.isfinite(hold_err) else 1e30,
            "peak_memory_bytes": max(vis_mem, hold_mem),
            "message": f"vis=({vis_msg}); hold=({hold_msg})",
        }
    }))


if __name__ == "__main__":
    main()
"#;

#[derive(Debug, Clone)]
pub struct OperatorDomainPack {
    pub id: String,
    pub python_bin: Option<PathBuf>,
    pub visible_shapes: Vec<(usize, usize)>,
    pub holdout_shapes: Vec<(usize, usize)>,
    pub max_abs_err_limit: f64,
    pub memory_limit_bytes: u64,
    pub timeout_secs: u64,
    pub seed: u64,
    pub min_holdout_gain: Option<f64>,
    pub max_holdout_regression_ratio: f64,
}

impl Default for OperatorDomainPack {
    fn default() -> Self {
        Self {
            id: "rmsnorm-operator-cpu".to_string(),
            python_bin: None,
            visible_shapes: vec![(16, 64), (32, 128), (64, 256)],
            holdout_shapes: vec![(48, 192), (96, 384)],
            max_abs_err_limit: 1e-5,
            memory_limit_bytes: 16 * 1024 * 1024,
            timeout_secs: 60,
            seed: 42,
            min_holdout_gain: None,
            max_holdout_regression_ratio: 1.15,
        }
    }
}

impl OperatorDomainPack {
    pub fn resolve_python(&self) -> Result<PathBuf, RsiError> {
        if let Some(ref p) = self.python_bin {
            return Ok(p.clone());
        }
        if let Ok(env_py) = std::env::var("PYTHON") {
            if !env_py.trim().is_empty() {
                return Ok(PathBuf::from(env_py));
            }
        }
        for cand in ["python", "python3"] {
            if let Ok(out) = Command::new(cand).arg("--version").output() {
                if out.status.success() {
                    return Ok(PathBuf::from(cand));
                }
            }
        }
        Err(RsiError::ProviderError(
            "no Python interpreter found in PYTHON env, 'python', or 'python3' for OperatorDomainPack"
                .to_string(),
        ))
    }

    pub fn evaluator_script_sha256() -> String {
        sha256_hex(FROZEN_RMSNORM_EVALUATOR_PY.as_bytes())
    }

    fn write_and_verify_frozen_evaluator(
        &self,
        eval_dir: &Path,
    ) -> Result<(PathBuf, String), RsiError> {
        std::fs::create_dir_all(eval_dir).map_err(|e| {
            RsiError::StorageError(format!(
                "create operator eval dir '{}': {e}",
                eval_dir.display()
            ))
        })?;
        let script_path = eval_dir.join("frozen_rmsnorm_eval.py");
        let expected_sha = Self::evaluator_script_sha256();
        if !script_path.exists() {
            std::fs::write(&script_path, FROZEN_RMSNORM_EVALUATOR_PY).map_err(|e| {
                RsiError::StorageError(format!(
                    "write frozen evaluator '{}': {e}",
                    script_path.display()
                ))
            })?;
        }
        let disk_bytes = std::fs::read(&script_path).map_err(|e| {
            RsiError::StorageError(format!(
                "read frozen evaluator '{}': {e}",
                script_path.display()
            ))
        })?;
        let actual_sha = sha256_hex(&disk_bytes);
        if actual_sha != expected_sha {
            return Err(RsiError::IntegrityViolation(format!(
                "frozen operator evaluator '{}' SHA-256 mismatch: expected {}, got {}",
                script_path.display(),
                expected_sha,
                actual_sha
            )));
        }
        Ok((script_path, expected_sha))
    }

    fn parse_side_outcome(
        &self,
        side: &serde_json::Value,
        eval_sha: &str,
        raw_log: &[u8],
    ) -> Result<DomainEvalOutcome, RsiError> {
        let samples: Vec<f64> = side
            .get("samples_ms")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                RsiError::AcceptanceRejected("missing samples_ms in operator eval".into())
            })?
            .iter()
            .filter_map(|x| x.as_f64())
            .collect();
        if samples.is_empty() {
            return Err(RsiError::AcceptanceRejected(
                "operator eval returned empty samples_ms".into(),
            ));
        }
        let visible_ok = side
            .get("visible_ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let holdout_ok = side
            .get("holdout_ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let timed_output_ok = side
            .get("timed_output_ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let max_abs_err = side
            .get("max_abs_err")
            .and_then(|v| v.as_f64())
            .unwrap_or(f64::INFINITY);
        let peak_mem = side
            .get("peak_memory_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(u64::MAX);
        let acc_ok = max_abs_err <= self.max_abs_err_limit && visible_ok && timed_output_ok;
        let mem_ok = peak_mem <= self.memory_limit_bytes;
        let constraints_passed = acc_ok && mem_ok && visible_ok && timed_output_ok;

        let mut constraint_details = BTreeMap::new();
        constraint_details.insert("visible_correctness".to_string(), visible_ok);
        constraint_details.insert("timed_output_ok".to_string(), timed_output_ok);
        constraint_details.insert("max_abs_err".to_string(), acc_ok);
        constraint_details.insert("peak_memory_bytes".to_string(), mem_ok);
        constraint_details.insert("holdout_shapes".to_string(), holdout_ok);

        let mut secondary = BTreeMap::new();
        secondary.insert("max_abs_err".to_string(), max_abs_err);
        secondary.insert("peak_memory_bytes".to_string(), peak_mem as f64);
        if let Some(hmed) = side.get("holdout_median_ms").and_then(|v| v.as_f64()) {
            if hmed.is_finite() {
                secondary.insert("holdout_median_ms".to_string(), hmed);
            }
        }
        if let Some(arr) = side.get("vis_per_shape_ms").and_then(|v| v.as_array()) {
            for (idx, val) in arr.iter().enumerate() {
                if let Some(f) = val.as_f64().filter(|x| x.is_finite()) {
                    secondary.insert(format!("vis_shape_{idx}_ms"), f);
                }
            }
        }
        if let Some(arr) = side.get("hold_per_shape_ms").and_then(|v| v.as_array()) {
            for (idx, val) in arr.iter().enumerate() {
                if let Some(f) = val.as_f64().filter(|x| x.is_finite()) {
                    secondary.insert(format!("hold_shape_{idx}_ms"), f);
                }
            }
        }

        let msg = side
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        Ok(DomainEvalOutcome {
            primary_metric_name: self.primary_metric().primary_metric_name,
            primary_samples: samples,
            secondary_metrics: secondary,
            constraints_passed,
            constraint_details,
            holdout_passed: holdout_ok,
            evaluator_sha256: eval_sha.to_string(),
            manifest_sha256: self.manifest_digest(),
            execution_mode: "local_cpu_python".to_string(),
            raw_log: raw_log.to_vec(),
            summary: format!("OperatorDomainPack (local_cpu_python): {msg}"),
        })
    }

    /// Reference unoptimized baseline RMSNorm Python source (`O0`).
    pub fn rmsnorm_o0_baseline_python() -> &'static str {
        r#"import math

def _sq(v):
    return math.pow(float(v), 2.0)

def _inv_sqrt(val):
    return 1.0 / math.sqrt(val)

def rmsnorm(x, weight, eps=1e-6):
    out = []
    for row in x:
        n = len(row)
        acc = 0.0
        for i in range(n):
            acc = acc + _sq(row[i])
        mean_sq = acc / float(n)
        out_row = []
        for i in range(n):
            normed = float(row[i]) * _inv_sqrt(mean_sq + eps)
            out_row.append(normed * float(weight[i]))
        out.append(out_row)
    return out
"#
    }

    /// First-generation improved RMSNorm Python source (`O1`: hoists inv_rms out of inner loop & replaces helper pow).
    pub fn rmsnorm_o1_hoisted_python() -> &'static str {
        r#"import math

def rmsnorm(x, weight, eps=1e-6):
    sqrt = math.sqrt
    out = []
    for row in x:
        n = len(row)
        acc = 0.0
        for j in range(n):
            v = float(row[j])
            acc = acc + v * v
        inv_rms = 1.0 / sqrt(acc / n + eps)
        out_row = []
        for j in range(n):
            out_row.append((row[j] * inv_rms) * weight[j])
        out.append(out_row)
    return out
"#
    }

    /// Second-generation improved RMSNorm Python source (`O2`: C-level map(mul) dot + hoisted zip comprehension).
    pub fn rmsnorm_o2_comprehension_python() -> &'static str {
        r#"import math
from operator import mul

def rmsnorm(x, weight, eps=1e-6):
    sqrt = math.sqrt
    w_len = len(weight)
    out = []
    append = out.append
    for row in x:
        s = 1.0 / sqrt(sum(map(mul, row, row)) / w_len + eps)
        append([v * s * w for v, w in zip(row, weight)])
    return out
"#
    }
}

impl DomainPack for OperatorDomainPack {
    fn domain_id(&self) -> &str {
        &self.id
    }

    fn target_type(&self) -> &str {
        "rmsnorm_operator"
    }

    fn primary_metric(&self) -> MetricSpec {
        MetricSpec {
            primary_metric_name: "runtime_ms".to_string(),
            unit: "ms".to_string(),
            direction: MetricDirection::LowerIsBetter,
            min_relative_gain: 0.05,
            min_samples: 5,
            alpha: 0.05,
            hard_constraints: self.constraints(),
        }
    }

    fn constraints(&self) -> Vec<ConstraintSpec> {
        vec![
            ConstraintSpec {
                name: "max_abs_err".to_string(),
                metric_name: "max_abs_err".to_string(),
                unit: "abs".to_string(),
                direction: MetricDirection::LowerIsBetter,
                limit: self.max_abs_err_limit,
            },
            ConstraintSpec {
                name: "peak_memory_bytes".to_string(),
                metric_name: "peak_memory_bytes".to_string(),
                unit: "bytes".to_string(),
                direction: MetricDirection::LowerIsBetter,
                limit: self.memory_limit_bytes as f64,
            },
        ]
    }

    fn manifest_digest(&self) -> String {
        let payload = serde_json::json!({
            "domain_id": self.id,
            "visible_shapes": self.visible_shapes,
            "holdout_shapes": self.holdout_shapes,
            "max_abs_err_limit": self.max_abs_err_limit,
            "memory_limit_bytes": self.memory_limit_bytes,
            "seed": self.seed,
            "min_holdout_gain": self.min_holdout_gain,
            "max_holdout_regression_ratio": self.max_holdout_regression_ratio,
            "evaluator_sha256": Self::evaluator_script_sha256(),
        });
        sha256_hex(payload.to_string().as_bytes())
    }

    fn evaluate_version(
        &self,
        version: &TargetVersion,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainEvalOutcome, RsiError> {
        let py = self.resolve_python()?;
        let (eval_script, eval_sha) = self.write_and_verify_frozen_evaluator(eval_dir)?;
        let vis_json = serde_json::to_string(&self.visible_shapes)
            .map_err(|e| RsiError::InvalidInput(format!("serialize visible shapes: {e}")))?;
        let hold_json = serde_json::to_string(&self.holdout_shapes)
            .map_err(|e| RsiError::InvalidInput(format!("serialize holdout shapes: {e}")))?;

        let mut cmd = Command::new(&py);
        cmd.arg(&eval_script)
            .arg("--mode")
            .arg("single")
            .arg("--cand")
            .arg(&version.artifact_ref)
            .arg("--samples")
            .arg(samples.max(3).to_string())
            .arg("--seed")
            .arg(self.seed.to_string())
            .arg("--visible")
            .arg(&vis_json)
            .arg("--holdout")
            .arg(&hold_json)
            .arg("--max-err")
            .arg(self.max_abs_err_limit.to_string())
            .arg("--mem-limit")
            .arg(self.memory_limit_bytes.to_string());

        let (ok, combined, _) = run_std_cmd_with_timeout(
            cmd,
            std::time::Duration::from_secs(self.timeout_secs.max(5)),
        )?;
        if !ok {
            return Err(RsiError::AcceptanceRejected(format!(
                "operator evaluator exited non-zero: {}",
                String::from_utf8_lossy(&combined)
            )));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&combined).map_err(|e| {
            RsiError::AcceptanceRejected(format!(
                "parse operator evaluator JSON: {e}; raw={}",
                String::from_utf8_lossy(&combined)
            ))
        })?;
        let cand_v = parsed.get("cand").ok_or_else(|| {
            RsiError::AcceptanceRejected("missing 'cand' in single operator eval".into())
        })?;
        self.parse_side_outcome(cand_v, &eval_sha, &combined)
    }

    fn compare_versions(
        &self,
        baseline: &TargetVersion,
        candidate: &TargetVersion,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainComparisonOutcome, RsiError> {
        let py = self.resolve_python()?;
        let (eval_script, eval_sha) = self.write_and_verify_frozen_evaluator(eval_dir)?;
        let vis_json = serde_json::to_string(&self.visible_shapes)
            .map_err(|e| RsiError::InvalidInput(format!("serialize visible shapes: {e}")))?;
        let hold_json = serde_json::to_string(&self.holdout_shapes)
            .map_err(|e| RsiError::InvalidInput(format!("serialize holdout shapes: {e}")))?;

        let mut cmd = Command::new(&py);
        cmd.arg(&eval_script)
            .arg("--mode")
            .arg("abba")
            .arg("--base")
            .arg(&baseline.artifact_ref)
            .arg("--cand")
            .arg(&candidate.artifact_ref)
            .arg("--samples")
            .arg(samples.max(3).to_string())
            .arg("--seed")
            .arg(self.seed.to_string())
            .arg("--visible")
            .arg(&vis_json)
            .arg("--holdout")
            .arg(&hold_json)
            .arg("--max-err")
            .arg(self.max_abs_err_limit.to_string())
            .arg("--mem-limit")
            .arg(self.memory_limit_bytes.to_string());

        let (ok, combined, _) = run_std_cmd_with_timeout(
            cmd,
            std::time::Duration::from_secs(self.timeout_secs.max(5)),
        )?;
        if !ok {
            return Err(RsiError::AcceptanceRejected(format!(
                "operator ABBA evaluator exited non-zero: {}",
                String::from_utf8_lossy(&combined)
            )));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&combined).map_err(|e| {
            RsiError::AcceptanceRejected(format!(
                "parse operator ABBA JSON: {e}; raw={}",
                String::from_utf8_lossy(&combined)
            ))
        })?;
        let base_v = parsed.get("base").ok_or_else(|| {
            RsiError::AcceptanceRejected("missing 'base' in operator ABBA eval".into())
        })?;
        let cand_v = parsed.get("cand").ok_or_else(|| {
            RsiError::AcceptanceRejected("missing 'cand' in operator ABBA eval".into())
        })?;
        let baseline = self.parse_side_outcome(base_v, &eval_sha, &combined)?;
        let mut candidate = self.parse_side_outcome(cand_v, &eval_sha, &combined)?;
        if let (Some(&base_h), Some(&cand_h)) = (
            baseline.secondary_metrics.get("holdout_median_ms"),
            candidate.secondary_metrics.get("holdout_median_ms"),
        ) {
            let ratio = self.max_holdout_regression_ratio.max(1.0);
            let regressed = cand_h > base_h * ratio;
            candidate
                .constraint_details
                .insert("holdout_perf_non_regression".to_string(), !regressed);
            if regressed {
                candidate.holdout_passed = false;
                candidate.summary.push_str(&format!(
                    " | holdout perf regressed: cand={cand_h:.3}ms > {ratio:.2}*base={:.3}ms",
                    base_h * ratio
                ));
            }
            for idx in 0..self.holdout_shapes.len() {
                let key = format!("hold_shape_{idx}_ms");
                if let (Some(&bh), Some(&ch)) = (
                    baseline.secondary_metrics.get(&key),
                    candidate.secondary_metrics.get(&key),
                ) {
                    if ch > bh * ratio {
                        candidate
                            .constraint_details
                            .insert("holdout_perf_per_shape".to_string(), false);
                        candidate.holdout_passed = false;
                        candidate.summary.push_str(&format!(
                            " | {key} regressed: cand={ch:.3}ms > {ratio:.2}*base={:.3}ms",
                            bh * ratio
                        ));
                    }
                }
            }
            if let Some(min_g) = self.min_holdout_gain {
                let hold_gain = if base_h > 0.0 {
                    (base_h - cand_h) / base_h
                } else {
                    0.0
                };
                let ok_gain = hold_gain >= min_g;
                candidate
                    .constraint_details
                    .insert("holdout_min_gain".to_string(), ok_gain);
                if !ok_gain {
                    candidate.holdout_passed = false;
                    candidate.summary.push_str(&format!(
                        " | holdout speedup {hold_gain:.4} < required min_holdout_gain {min_g:.4}"
                    ));
                }
            }
        }
        Ok(DomainComparisonOutcome {
            baseline,
            candidate,
            interleaved_abba: true,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerPolicyConfig {
    pub max_concurrency: usize,
    pub priority_weight: f64,
    pub aging_rate_per_tick: f64,
    #[serde(default = "default_scheduler_starvation_limit")]
    pub max_wait_ticks_hint: u64,
}

fn default_scheduler_starvation_limit() -> u64 {
    25
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadJob {
    pub id: u64,
    pub arrival_tick: u64,
    pub duration_ticks: u64,
    pub base_priority: f64,
}

#[derive(Debug, Clone)]
pub struct SchedulerPolicyDomainPack {
    pub id: String,
    pub max_allowed_concurrency: usize,
    pub max_starvation_ticks_limit: u64,
    pub visible_traces: Vec<Vec<WorkloadJob>>,
    pub holdout_traces: Vec<Vec<WorkloadJob>>,
}

impl Default for SchedulerPolicyDomainPack {
    fn default() -> Self {
        let make_trace = |seed: u64, holdout: bool| -> Vec<WorkloadJob> {
            let mut jobs = Vec::with_capacity(40);
            let h_shift = if holdout { 1 } else { 0 };
            let batch_dur = 11 + ((seed * 3 + h_shift) % 3);
            jobs.push(WorkloadJob {
                id: 1,
                arrival_tick: 0,
                duration_ticks: batch_dur,
                base_priority: 1.0,
            });
            let init_short = 15 + ((seed + h_shift) % 3);
            for idx in 0..init_short {
                jobs.push(WorkloadJob {
                    id: idx + 10,
                    arrival_tick: if holdout && idx % 7 == 0 { 1 } else { 0 },
                    duration_ticks: 1,
                    base_priority: 9.0 + ((idx + seed + h_shift) % 3) as f64,
                });
            }
            let tail_len = 20 + ((seed + h_shift) % 2);
            let stride = if holdout { 3 } else { 1 };
            for t in 1..=tail_len {
                jobs.push(WorkloadJob {
                    id: 100 + t,
                    arrival_tick: t,
                    duration_ticks: 1 + ((t * stride + seed) % 2),
                    base_priority: 9.0 + ((t + seed) % 3) as f64,
                });
            }
            jobs
        };
        let visible_traces = (0..6u64).map(|s| make_trace(s, false)).collect();
        let holdout_traces = (101..105u64).map(|s| make_trace(s, true)).collect();
        Self {
            id: "scheduler-policy-replay".to_string(),
            max_allowed_concurrency: 2,
            max_starvation_ticks_limit: 20,
            visible_traces,
            holdout_traces,
        }
    }
}

struct TraceReplayMetrics {
    p95_completion_ticks: f64,
    max_wait_ticks: u64,
    capacity_violations: u64,
    all_completed: bool,
}

impl SchedulerPolicyDomainPack {
    pub fn evaluator_sha256() -> String {
        sha256_hex(b"scheduler-policy-deterministic-discrete-event-replay-v1")
    }

    fn replay_trace(
        &self,
        cfg: &SchedulerPolicyConfig,
        trace: &[WorkloadJob],
    ) -> TraceReplayMetrics {
        if cfg.max_concurrency == 0 || cfg.max_concurrency > self.max_allowed_concurrency {
            return TraceReplayMetrics {
                p95_completion_ticks: 1e9,
                max_wait_ticks: u64::MAX,
                capacity_violations: 1,
                all_completed: false,
            };
        }
        #[derive(Clone)]
        struct RunningJob {
            finish_tick: u64,
        }
        let mut pending: Vec<&WorkloadJob> = trace.iter().collect();
        pending.sort_by_key(|j| (j.arrival_tick, j.id));
        let mut next_arrival_idx = 0usize;
        let mut ready: Vec<&WorkloadJob> = Vec::new();
        let mut running: Vec<RunningJob> = Vec::new();
        let mut completions: Vec<u64> = Vec::with_capacity(trace.len());
        let mut max_wait: u64 = 0;
        let mut capacity_violations: u64 = 0;

        for tick in 0..10_000u64 {
            running.retain(|r| r.finish_tick > tick);
            while next_arrival_idx < pending.len() && pending[next_arrival_idx].arrival_tick <= tick
            {
                ready.push(pending[next_arrival_idx]);
                next_arrival_idx += 1;
            }
            while running.len() < cfg.max_concurrency && !ready.is_empty() {
                // Score = shortest-job / priority-weighted utility + starvation-preventing aging.
                let mut best_idx = 0usize;
                let mut best_score = f64::NEG_INFINITY;
                for (idx, job) in ready.iter().enumerate() {
                    let wait = tick.saturating_sub(job.arrival_tick) as f64;
                    let dur_bonus = 1.0 / (job.duration_ticks.max(1) as f64);
                    let score = job.base_priority * cfg.priority_weight * dur_bonus
                        + wait * cfg.aging_rate_per_tick;
                    if score > best_score {
                        best_score = score;
                        best_idx = idx;
                    }
                }
                let chosen = ready.remove(best_idx);
                let wait = tick.saturating_sub(chosen.arrival_tick);
                max_wait = max_wait.max(wait);
                let finish = tick + chosen.duration_ticks.max(1);
                if finish <= 10_000 {
                    completions.push(finish.saturating_sub(chosen.arrival_tick));
                }
                running.push(RunningJob {
                    finish_tick: finish,
                });
                if running.len() > cfg.max_concurrency {
                    capacity_violations += 1;
                }
            }
            if next_arrival_idx == pending.len() && ready.is_empty() && running.is_empty() {
                break;
            }
        }

        let all_completed = completions.len() == trace.len();
        completions.sort_unstable();
        let p95 = if completions.is_empty() {
            1e9
        } else {
            let idx = ((completions.len() as f64 * 0.95).ceil() as usize)
                .saturating_sub(1)
                .min(completions.len() - 1);
            completions[idx] as f64
        };
        TraceReplayMetrics {
            p95_completion_ticks: p95,
            max_wait_ticks: max_wait,
            capacity_violations,
            all_completed,
        }
    }
}

impl DomainPack for SchedulerPolicyDomainPack {
    fn domain_id(&self) -> &str {
        &self.id
    }

    fn target_type(&self) -> &str {
        "scheduler_policy"
    }

    fn primary_metric(&self) -> MetricSpec {
        MetricSpec {
            primary_metric_name: "p95_completion_ticks".to_string(),
            unit: "ticks".to_string(),
            direction: MetricDirection::LowerIsBetter,
            min_relative_gain: 0.05,
            min_samples: 5,
            alpha: 0.05,
            hard_constraints: self.constraints(),
        }
    }

    fn constraints(&self) -> Vec<ConstraintSpec> {
        vec![
            ConstraintSpec {
                name: "max_wait_ticks".to_string(),
                metric_name: "max_wait_ticks".to_string(),
                unit: "ticks".to_string(),
                direction: MetricDirection::LowerIsBetter,
                limit: self.max_starvation_ticks_limit as f64,
            },
            ConstraintSpec {
                name: "capacity_violations".to_string(),
                metric_name: "capacity_violations".to_string(),
                unit: "count".to_string(),
                direction: MetricDirection::LowerIsBetter,
                limit: 0.0,
            },
        ]
    }

    fn manifest_digest(&self) -> String {
        let payload = serde_json::json!({
            "domain_id": self.id,
            "max_allowed_concurrency": self.max_allowed_concurrency,
            "max_starvation_ticks_limit": self.max_starvation_ticks_limit,
            "visible_traces": self.visible_traces,
            "holdout_traces": self.holdout_traces,
            "evaluator_sha256": Self::evaluator_sha256(),
        });
        sha256_hex(payload.to_string().as_bytes())
    }

    fn evaluate_version(
        &self,
        version: &TargetVersion,
        _eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainEvalOutcome, RsiError> {
        let raw = std::fs::read_to_string(&version.artifact_ref).map_err(|e| {
            RsiError::StorageError(format!(
                "read scheduler policy '{}': {e}",
                version.artifact_ref
            ))
        })?;
        let cfg: SchedulerPolicyConfig = serde_json::from_str(&raw).map_err(|e| {
            RsiError::InvalidInput(format!(
                "parse scheduler policy JSON '{}': {e}",
                version.artifact_ref
            ))
        })?;

        let mut p95_samples = Vec::new();
        let mut worst_wait: u64 = 0;
        let mut total_cap_viol: u64 = 0;
        let mut all_done = true;

        let count = samples.max(self.visible_traces.len()).max(3);
        for i in 0..count {
            let trace = &self.visible_traces[i % self.visible_traces.len()];
            let m = self.replay_trace(&cfg, trace);
            p95_samples.push(m.p95_completion_ticks);
            worst_wait = worst_wait.max(m.max_wait_ticks);
            total_cap_viol += m.capacity_violations;
            all_done &= m.all_completed;
        }

        let mut holdout_ok = !self.holdout_traces.is_empty();
        let mut holdout_p95s = Vec::with_capacity(self.holdout_traces.len());
        for htrace in &self.holdout_traces {
            let m = self.replay_trace(&cfg, htrace);
            holdout_p95s.push(m.p95_completion_ticks);
            worst_wait = worst_wait.max(m.max_wait_ticks);
            total_cap_viol += m.capacity_violations;
            all_done &= m.all_completed;
            if !m.all_completed
                || m.capacity_violations > 0
                || m.max_wait_ticks > self.max_starvation_ticks_limit
            {
                holdout_ok = false;
            }
        }
        holdout_p95s.sort_by(|a, b| a.total_cmp(b));
        let holdout_p95_med = if holdout_p95s.is_empty() {
            1e9
        } else {
            holdout_p95s[holdout_p95s.len() / 2]
        };

        let cap_ok = total_cap_viol == 0 && all_done;
        let wait_ok = worst_wait <= self.max_starvation_ticks_limit;
        let constraints_passed = cap_ok && wait_ok;

        let mut constraint_details = BTreeMap::new();
        constraint_details.insert("capacity_and_completion".to_string(), cap_ok);
        constraint_details.insert("starvation_limit".to_string(), wait_ok);
        constraint_details.insert("holdout_traces".to_string(), holdout_ok);

        let mut secondary = BTreeMap::new();
        secondary.insert("max_wait_ticks".to_string(), worst_wait as f64);
        secondary.insert("capacity_violations".to_string(), total_cap_viol as f64);
        secondary.insert("holdout_p95_median".to_string(), holdout_p95_med);

        let summary = format!(
            "SchedulerPolicyDomainPack (replay_only): traces={}, worst_wait={}, cap_viol={}, holdout_ok={}",
            p95_samples.len(),
            worst_wait,
            total_cap_viol,
            holdout_ok
        );
        let raw_log = summary.as_bytes().to_vec();

        Ok(DomainEvalOutcome {
            primary_metric_name: self.primary_metric().primary_metric_name,
            primary_samples: p95_samples,
            secondary_metrics: secondary,
            constraints_passed,
            constraint_details,
            holdout_passed: holdout_ok,
            evaluator_sha256: Self::evaluator_sha256(),
            manifest_sha256: self.manifest_digest(),
            execution_mode: "replay_only".to_string(),
            raw_log,
            summary,
        })
    }

    fn compare_versions(
        &self,
        baseline: &TargetVersion,
        candidate: &TargetVersion,
        eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainComparisonOutcome, RsiError> {
        let base_out = self.evaluate_version(baseline, eval_dir, samples)?;
        let mut cand_out = self.evaluate_version(candidate, eval_dir, samples)?;
        let base_h = base_out
            .secondary_metrics
            .get("holdout_p95_median")
            .copied()
            .unwrap_or(1e9);
        let cand_h = cand_out
            .secondary_metrics
            .get("holdout_p95_median")
            .copied()
            .unwrap_or(1e9);
        if cand_out.holdout_passed && cand_h > base_h * 1.02 {
            cand_out.holdout_passed = false;
            cand_out
                .constraint_details
                .insert("holdout_p95_non_regression".to_string(), false);
        }
        Ok(DomainComparisonOutcome {
            baseline: base_out,
            candidate: cand_out,
            interleaved_abba: false,
        })
    }
}

#[derive(Debug, Clone)]
pub struct SelfHarnessDomainPack {
    pub id: String,
    pub suite_name: String,
    pub spec_template: CandidateEvalSpec,
}

impl SelfHarnessDomainPack {
    pub fn for_worktree(repo_worktree: impl Into<PathBuf>) -> Self {
        let spec = CandidateEvalSpec::for_worktree(repo_worktree);
        Self {
            id: "self-harness-rust".to_string(),
            suite_name: spec.suite_name.clone(),
            spec_template: spec,
        }
    }

    pub fn evaluator_sha256(&self) -> String {
        sha256_hex(format!("self-harness-evaluator-v2:{}", self.suite_name).as_bytes())
    }

    fn tests_passed(metrics: &ReleaseBenchmarkMetrics) -> bool {
        metrics.tests_ok
            && metrics.tests_counted_exact
            && metrics.tests_passed > 0
            && metrics.tests_failed == 0
    }

    fn outcome(
        &self,
        metrics: &ReleaseBenchmarkMetrics,
        raw_log: Vec<u8>,
        expected: usize,
        interleaved: bool,
        coverage: bool,
    ) -> DomainEvalOutcome {
        let tests_ok = Self::tests_passed(metrics);
        let complete = metrics.bench_samples_ms.len() == expected.max(3)
            && metrics.bench_samples_ms.iter().all(|&ms| ms > 0);
        let valid =
            metrics.build_ok && tests_ok && metrics.handoff_assertions_ok && complete && coverage;
        let details = BTreeMap::from([
            ("build_ok".into(), metrics.build_ok),
            ("tests_counted_exact".into(), metrics.tests_counted_exact),
            ("test_coverage_preserved".into(), coverage),
            ("all_tests_passed".into(), tests_ok),
            (
                "handoff_assertions_ok".into(),
                metrics.handoff_assertions_ok,
            ),
            ("complete_samples".into(), complete),
        ]);
        let secondary = BTreeMap::from([
            ("tests_passed".into(), metrics.tests_passed as f64),
            ("tests_failed".into(), metrics.tests_failed as f64),
            (
                "handoff_payload_bytes".into(),
                metrics.handoff_payload_bytes as f64,
            ),
        ]);
        let samples = if valid {
            metrics.bench_samples_ms.iter().map(|&v| v as f64).collect()
        } else {
            Vec::new()
        };
        let mut summary = format!(
            "SelfHarnessDomainPack interleaved_abba={interleaved} checks={details:?} samples_ms={samples:?}"
        );
        if !valid
            && std::env::temp_dir()
                .ancestors()
                .any(|p| p.join(".git").exists())
        {
            summary.push_str(
                ". The temporary directory is inside a Git checkout. Use a private non-Git temporary directory for isolated handoff tests.",
            );
        }
        DomainEvalOutcome {
            primary_metric_name: self.primary_metric().primary_metric_name,
            primary_samples: samples,
            secondary_metrics: secondary,
            constraints_passed: valid,
            constraint_details: details,
            holdout_passed: valid,
            evaluator_sha256: self.evaluator_sha256(),
            manifest_sha256: self.manifest_digest(),
            execution_mode: "harness_worktree_eval".into(),
            raw_log,
            summary,
        }
    }

    fn build_spec_for_version(
        &self,
        version: &TargetVersion,
        samples: usize,
    ) -> Result<CandidateEvalSpec, RsiError> {
        let mut spec = self.spec_template.clone();
        spec.bench_samples = samples.max(3);
        let art_path = PathBuf::from(&version.artifact_ref);
        if art_path.is_dir() {
            if spec.binary_override.is_some()
                || version.content_sha256 != sha256_hex(version.artifact_ref.as_bytes())
            {
                return Err(RsiError::IntegrityViolation(
                    "ambiguous self-harness directory version".into(),
                ));
            }
            spec.worktree = art_path;
        } else {
            EvaluationIntegrityGuard::verify_artifact_digest(&art_path, &version.content_sha256)?;
            spec.binary_override = Some(art_path);
        }
        if let Some(sha) = version.metadata.get("commit_sha") {
            spec.candidate_commit_sha = Some(sha.clone());
        }
        Ok(spec)
    }

    fn verify_measured_binary(
        version: &TargetVersion,
        spec: &CandidateEvalSpec,
        metrics: &ReleaseBenchmarkMetrics,
    ) -> Result<(), RsiError> {
        if spec.binary_override.is_some() && version.content_sha256 != metrics.binary_sha256 {
            return Err(RsiError::IntegrityViolation(
                "measured self-harness binary changed".into(),
            ));
        }
        Ok(())
    }
}

impl DomainPack for SelfHarnessDomainPack {
    fn domain_id(&self) -> &str {
        &self.id
    }

    fn target_type(&self) -> &str {
        "rust_harness_binary"
    }

    fn primary_metric(&self) -> MetricSpec {
        MetricSpec {
            primary_metric_name: "handoff_recovery_median_ms".to_string(),
            unit: "ms".to_string(),
            direction: MetricDirection::LowerIsBetter,
            min_relative_gain: 0.05,
            min_samples: 3,
            alpha: 0.05,
            hard_constraints: self.constraints(),
        }
    }

    fn constraints(&self) -> Vec<ConstraintSpec> {
        vec![ConstraintSpec {
            name: "tests_failed".to_string(),
            metric_name: "tests_failed".to_string(),
            unit: "count".to_string(),
            direction: MetricDirection::LowerIsBetter,
            limit: 0.0,
        }]
    }

    fn manifest_digest(&self) -> String {
        let payload = serde_json::json!({
            "domain_id": self.id,
            "suite_name": self.suite_name,
            "evaluator_sha256": self.evaluator_sha256(),
        });
        sha256_hex(payload.to_string().as_bytes())
    }

    fn evaluate_version(
        &self,
        version: &TargetVersion,
        _eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainEvalOutcome, RsiError> {
        let spec = self.build_spec_for_version(version, samples)?;
        let (metrics, log_bytes) = measure_worktree_suite(&spec)?;
        Self::verify_measured_binary(version, &spec, &metrics)?;
        Ok(self.outcome(&metrics, log_bytes, samples, false, true))
    }

    fn compare_versions(
        &self,
        baseline: &TargetVersion,
        candidate: &TargetVersion,
        _eval_dir: &Path,
        samples: usize,
    ) -> Result<DomainComparisonOutcome, RsiError> {
        let mut base_spec = self.build_spec_for_version(baseline, samples)?;
        let mut cand_spec = self.build_spec_for_version(candidate, samples)?;
        base_spec.baseline_commit_sha = baseline.metadata.get("commit_sha").cloned();
        cand_spec.baseline_commit_sha = baseline.metadata.get("commit_sha").cloned();

        // A paired binary comparison already warms and measures both sides.
        // Keep build and test preflight, but don't run two unused solo series.
        let pair = base_spec
            .binary_override
            .as_ref()
            .zip(cand_spec.binary_override.as_ref());
        let (mut base, base_log) =
            measure_worktree_suite_internal(&base_spec, None, pair.is_none())?;
        let (mut cand, mut cand_log) =
            measure_worktree_suite_internal(&cand_spec, None, pair.is_none())?;
        Self::verify_measured_binary(baseline, &base_spec, &base)?;
        Self::verify_measured_binary(candidate, &cand_spec, &cand)?;
        // Preflight sorts the names. Consume each match once because different
        // crates may have tests with the same name.
        let mut names = cand.passed_test_names.iter();
        let coverage = cand.tests_passed >= base.tests_passed
            && base
                .passed_test_names
                .iter()
                .all(|n| names.any(|candidate_name| candidate_name == n));
        let mut interleaved_abba = false;
        // The decision stores the candidate log. Include both preflights there.
        cand_log.extend_from_slice(b"\n=== BASELINE PREFLIGHT ===\n");
        cand_log.extend_from_slice(&base_log);
        if let Some((a, b)) = pair {
            if base.build_ok
                && Self::tests_passed(&base)
                && cand.build_ok
                && Self::tests_passed(&cand)
                && coverage
            {
                EvaluationIntegrityGuard::verify_artifact_digest(a, &base.binary_sha256)?;
                EvaluationIntegrityGuard::verify_artifact_digest(b, &cand.binary_sha256)?;
                let ab = run_interleaved_ab_bench(
                    a,
                    b,
                    samples.max(3),
                    std::time::Duration::from_secs(60),
                    &base_spec.sandbox_command,
                    base_spec.require_sandbox,
                )?;
                EvaluationIntegrityGuard::verify_artifact_digest(a, &base.binary_sha256)?;
                EvaluationIntegrityGuard::verify_artifact_digest(b, &cand.binary_sha256)?;
                base.handoff_assertions_ok = ab.a_bench_ok && ab.a_assertions_ok;
                cand.handoff_assertions_ok = ab.b_bench_ok && ab.b_assertions_ok;
                base.bench_samples_ms = ab.a_samples_ms;
                cand.bench_samples_ms = ab.b_samples_ms;
                base.handoff_payload_bytes = ab.a_payload_bytes;
                cand.handoff_payload_bytes = ab.b_payload_bytes;
                cand_log.extend_from_slice(&ab.log);
                interleaved_abba = true;
            } else {
                // Preflight without a handoff run must not count as a successful handoff.
                base.handoff_assertions_ok = false;
                cand.handoff_assertions_ok = false;
            }
        }

        let receipt = |m: &ReleaseBenchmarkMetrics| {
            serde_json::json!({
                "binary_sha256": m.binary_sha256,
                "attempt_ms": m.bench_samples_ms,
                "build_ok": m.build_ok,
                "tests_ok": m.tests_ok,
                "tests_counted_exact": m.tests_counted_exact,
                "handoff_assertions_ok": m.handoff_assertions_ok,
            })
        };
        cand_log.extend_from_slice(b"\n=== SELF HARNESS PAIR V2 ===\n");
        cand_log.extend_from_slice(
            serde_json::json!({
                "interleaved_abba": interleaved_abba,
                "coverage": coverage,
                "baseline": receipt(&base),
                "candidate": receipt(&cand),
            })
            .to_string()
            .as_bytes(),
        );
        Ok(DomainComparisonOutcome {
            baseline: self.outcome(&base, base_log, samples, interleaved_abba, true),
            candidate: self.outcome(&cand, cand_log, samples, interleaved_abba, coverage),
            interleaved_abba,
        })
    }
}
