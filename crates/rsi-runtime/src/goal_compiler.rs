use chrono::Utc;
use rsi_core::id::{new_goal_contract_id, sha256_hex};
use rsi_core::{
    CandidateKind, GoalAdmissionPolicy, GoalContract, GoalContractStatus, MetricSpec,
    PortfolioAllocationDecision, PortfolioAllocationRequest, Principal, PromotionPath,
    PromotionTier, RiskLevel, RsiError, TaskKind,
};
use rsi_storage::{HoldoutVault, SqliteStore};

use crate::knowledge::KnowledgeManager;

pub struct GoalAdmissionGuard;

impl GoalAdmissionGuard {
    pub fn check_admission(
        policy: &GoalAdmissionPolicy,
        raw_goal_text: &str,
        requested_tools: &[String],
    ) -> Result<(), RsiError> {
        let lower = raw_goal_text.to_ascii_lowercase();
        for kw in &policy.prohibited_keywords {
            let kl = kw.trim().to_ascii_lowercase();
            if !kl.is_empty() && lower.contains(&kl) {
                return Err(RsiError::PermissionDenied(format!(
                    "goal rejected by GoalAdmissionPolicy: prohibited intent keyword '{kw}'"
                )));
            }
        }
        for tool in requested_tools {
            if !policy.allowed_tool_pool.iter().any(|t| t == tool) {
                return Err(RsiError::PermissionDenied(format!(
                    "goal requested unauthorized tool '{tool}' outside Owner allowed_tool_pool; explicit Owner approval required"
                )));
            }
        }
        Ok(())
    }
}

pub struct CompileGoalParams {
    pub task_id: String,
    pub raw_goal_text: String,
    pub normalized_objective: String,
    pub target_type: CandidateKind,
    pub risk_level: RiskLevel,
    pub metric_spec: MetricSpec,
    pub allowed_tools: Vec<String>,
    pub explicit_ambiguities: Vec<String>,
    pub holdout_id: Option<String>,
    pub holdout_rev: Option<u32>,
}

pub struct GoalCompiler {
    store: SqliteStore,
    knowledge: KnowledgeManager,
    vault: HoldoutVault,
}

impl GoalCompiler {
    pub fn new(store: SqliteStore, knowledge: KnowledgeManager) -> Self {
        let data_dir = store
            .db_path()
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let vault = HoldoutVault::new(&data_dir).expect("open HoldoutVault next to state.db");
        Self {
            store,
            knowledge,
            vault,
        }
    }

    pub fn select_template_pack(
        &self,
        target_type: CandidateKind,
        metric_spec: &MetricSpec,
    ) -> Result<Option<String>, RsiError> {
        let packs = self.store.list_pack_manifests()?;
        if let Some(p) = packs.into_iter().rev().find(|p| {
            p.frozen
                && p.target_type == target_type
                && p.metric_spec.direction == metric_spec.direction
                && (metric_spec.unit.is_empty()
                    || p.metric_spec.unit.eq_ignore_ascii_case(&metric_spec.unit))
        }) {
            return Ok(Some(p.id));
        }
        Ok(None)
    }

    pub fn promotion_path_for_risk(risk: RiskLevel, policy: &GoalAdmissionPolicy) -> PromotionPath {
        match risk {
            RiskLevel::Low => PromotionPath::AutoIfVerifiedGain,
            RiskLevel::Medium => PromotionPath::CanaryThenPromote,
            RiskLevel::High | RiskLevel::Critical => {
                if policy.allow_high_risk_auto_adopt {
                    PromotionPath::CanaryThenPromote
                } else {
                    PromotionPath::OwnerApprovalRequired
                }
            }
        }
    }

    fn detect_ambiguities(params: &CompileGoalParams) -> Vec<String> {
        let mut ambs = params.explicit_ambiguities.clone();
        let lower = params.raw_goal_text.to_ascii_lowercase();
        for vague in ["tbd", "to be decided", "etc", "as appropriate", "somehow"] {
            if lower.contains(vague) {
                ambs.push(format!("vague placeholder '{vague}' in goal text"));
            }
        }
        if params.metric_spec.primary_metric_name.trim().is_empty()
            || params
                .metric_spec
                .primary_metric_name
                .eq_ignore_ascii_case("unspecified")
        {
            ambs.push("primary metric name is unspecified".to_string());
        }
        ambs
    }

    pub fn compute_contract_digest(c: &GoalContract) -> String {
        let payload = serde_json::json!({
            "id": c.id,
            "task_id": c.task_id,
            "normalized_objective": c.normalized_objective,
            "target_type": c.target_type,
            "risk_level": c.risk_level,
            "promotion_path": c.promotion_path,
            "metric_spec": c.metric_spec,
            "allowed_tools": c.allowed_tools,
            "writable_paths": c.writable_paths,
            "promotion_tier": c.promotion_tier,
            "reject_if_gain_gt": c.reject_if_gain_gt,
            "pack_id": c.pack_id,
            "holdout_id": c.holdout_id,
            "holdout_rev": c.holdout_rev,
            "clarifications": c.clarifications,
        });
        sha256_hex(payload.to_string().as_bytes())
    }

    pub fn compile_goal(
        &self,
        policy: &GoalAdmissionPolicy,
        params: CompileGoalParams,
    ) -> Result<GoalContract, RsiError> {
        GoalAdmissionGuard::check_admission(policy, &params.raw_goal_text, &params.allowed_tools)?;
        let _ = self.store.get_task(&params.task_id)?;

        let ambiguities = Self::detect_ambiguities(&params);
        let promotion_path = Self::promotion_path_for_risk(params.risk_level, policy);
        let template_pack = self.select_template_pack(params.target_type, &params.metric_spec)?;
        let status = if ambiguities.is_empty() {
            GoalContractStatus::Draft
        } else {
            GoalContractStatus::NeedsClarification
        };
        let now = Utc::now();
        let mut contract = GoalContract {
            id: new_goal_contract_id(),
            task_id: params.task_id.clone(),
            raw_goal_text: params.raw_goal_text,
            normalized_objective: params.normalized_objective,
            target_type: params.target_type,
            risk_level: params.risk_level,
            promotion_path,
            metric_spec: params.metric_spec,
            allowed_tools: params.allowed_tools,
            writable_paths: Vec::new(),
            promotion_tier: PromotionTier::default(),
            reject_if_gain_gt: None,
            ambiguities,
            clarifications: Vec::new(),
            pack_id: template_pack,
            holdout_id: params.holdout_id,
            holdout_rev: params.holdout_rev,
            status,
            contract_sha256: String::new(),
            owner_signature: None,
            created_at: now,
            updated_at: now,
        };
        contract.contract_sha256 = Self::compute_contract_digest(&contract);
        self.store.upsert_goal_contract(&contract, "Compiled")?;

        let _ = self.knowledge.add_entry(
            format!(
                "Compiled GoalContract '{}' ({:?})",
                contract.id, contract.risk_level
            ),
            rsi_core::KnowledgeCategory::Fact,
            format!(
                "objective='{}', status={:?}, promotion={:?}, ambiguities={}",
                contract.normalized_objective,
                contract.status,
                contract.promotion_path,
                contract.ambiguities.len()
            ),
            params.task_id,
            "goal-compiler",
            vec![],
            "goal-onboarding",
            rsi_core::VerificationStatus::Verified,
            9_000,
            rsi_core::AccessScope::TaskPrivate(contract.task_id.clone()),
        );
        Ok(contract)
    }

    pub fn resolve_clarification(
        &self,
        principal: &Principal,
        contract_id: &str,
        clarification_answers: Vec<String>,
        override_metric_name: Option<String>,
    ) -> Result<GoalContract, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot resolve GoalContract clarifications; Owner required",
                principal.id, principal.kind
            )));
        }
        let mut c = self.store.get_goal_contract(contract_id)?;
        if clarification_answers.is_empty() && override_metric_name.is_none() {
            return Err(RsiError::InvalidInput(
                "clarification requires at least one answer or metric override".to_string(),
            ));
        }
        c.clarifications.extend(clarification_answers);
        if let Some(m) = override_metric_name {
            c.metric_spec.primary_metric_name = m;
        }
        c.ambiguities.clear();
        if c.metric_spec.primary_metric_name.trim().is_empty()
            || c.metric_spec
                .primary_metric_name
                .eq_ignore_ascii_case("unspecified")
        {
            c.ambiguities
                .push("primary metric name is unspecified".to_string());
        }
        c.status = if c.ambiguities.is_empty() {
            GoalContractStatus::Draft
        } else {
            GoalContractStatus::NeedsClarification
        };
        c.contract_sha256 = Self::compute_contract_digest(&c);
        c.updated_at = Utc::now();
        self.store.upsert_goal_contract(&c, "Clarified")?;
        Ok(c)
    }

    pub fn set_contract_boundary(
        &self,
        principal: &Principal,
        contract_id: &str,
        writable_paths: Vec<String>,
        promotion_tier: PromotionTier,
        reject_if_gain_gt: Option<f64>,
    ) -> Result<GoalContract, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot set GoalContract boundary; Owner required",
                principal.id, principal.kind
            )));
        }
        let mut c = self.store.get_goal_contract(contract_id)?;
        c.writable_paths = writable_paths;
        c.promotion_tier = promotion_tier;
        c.reject_if_gain_gt = reject_if_gain_gt;
        c.contract_sha256 = Self::compute_contract_digest(&c);
        c.updated_at = Utc::now();
        self.store.upsert_goal_contract(&c, "BoundaryUpdated")?;
        Ok(c)
    }

    pub fn bind_pack_to_contract(
        &self,
        principal: &Principal,
        contract_id: &str,
        pack_id: &str,
        holdout_id: Option<String>,
        holdout_rev: Option<u32>,
    ) -> Result<GoalContract, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot bind pack to GoalContract; Owner required",
                principal.id, principal.kind
            )));
        }
        let mut c = self.store.get_goal_contract(contract_id)?;
        let pack = self.store.get_pack_manifest(pack_id)?;
        if !pack.frozen {
            return Err(RsiError::IntegrityViolation(format!(
                "cannot bind unfrozen PackManifest '{pack_id}' to GoalContract '{contract_id}'"
            )));
        }
        if pack.target_type != c.target_type {
            return Err(RsiError::InvalidInput(format!(
                "PackManifest '{pack_id}' target_type {:?} != GoalContract target_type {:?}",
                pack.target_type, c.target_type
            )));
        }
        if pack.metric_spec.direction != c.metric_spec.direction {
            return Err(RsiError::InvalidInput(format!(
                "PackManifest '{pack_id}' metric direction {:?} != GoalContract metric direction {:?}",
                pack.metric_spec.direction, c.metric_spec.direction
            )));
        }
        if !c.metric_spec.primary_metric_name.trim().is_empty()
            && !c
                .metric_spec
                .primary_metric_name
                .eq_ignore_ascii_case("unspecified")
            && pack.metric_spec.primary_metric_name != c.metric_spec.primary_metric_name
        {
            return Err(RsiError::InvalidInput(format!(
                "PackManifest '{pack_id}' metric '{}' != GoalContract metric '{}'",
                pack.metric_spec.primary_metric_name, c.metric_spec.primary_metric_name
            )));
        }
        if !c.metric_spec.unit.trim().is_empty() && pack.metric_spec.unit != c.metric_spec.unit {
            return Err(RsiError::InvalidInput(format!(
                "PackManifest '{pack_id}' unit '{}' != GoalContract unit '{}'",
                pack.metric_spec.unit, c.metric_spec.unit
            )));
        }
        c.pack_id = Some(pack_id.to_string());
        if holdout_id.is_some() {
            c.holdout_id = holdout_id;
            c.holdout_rev = holdout_rev;
        }
        c.contract_sha256 = Self::compute_contract_digest(&c);
        c.updated_at = Utc::now();
        self.store.upsert_goal_contract(&c, "PackBound")?;
        Ok(c)
    }

    pub fn freeze_contract(
        &self,
        principal: &Principal,
        contract_id: &str,
    ) -> Result<GoalContract, RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot freeze GoalContract; Owner required",
                principal.id, principal.kind
            )));
        }
        let mut c = self.store.get_goal_contract(contract_id)?;
        if !c.ambiguities.is_empty() || c.status == GoalContractStatus::NeedsClarification {
            return Err(RsiError::InvalidStateTransition {
                entity: "GoalContract",
                id: c.id,
                from: "NeedsClarification".to_string(),
                to: "Frozen".to_string(),
            });
        }
        if matches!(
            c.status,
            GoalContractStatus::Revoked | GoalContractStatus::ProxyDrifted
        ) {
            return Err(RsiError::InvalidStateTransition {
                entity: "GoalContract",
                id: c.id,
                from: format!("{:?}", c.status),
                to: "Frozen".to_string(),
            });
        }
        c.status = GoalContractStatus::Frozen;
        c.contract_sha256 = Self::compute_contract_digest(&c);
        c.owner_signature = Some(self.vault.sign_owner_record(
            principal,
            "goal-contract",
            &format!("{}:{}", c.id, c.contract_sha256),
        )?);
        c.updated_at = Utc::now();
        self.store.upsert_goal_contract(&c, "Frozen")?;
        Ok(c)
    }

    pub fn verify_frozen_contract(&self, c: &GoalContract) -> Result<(), RsiError> {
        if c.status != GoalContractStatus::Frozen {
            return Err(RsiError::InvalidStateTransition {
                entity: "GoalContract",
                id: c.id.clone(),
                from: format!("{:?}", c.status),
                to: "Frozen".to_string(),
            });
        }
        let expected = Self::compute_contract_digest(c);
        if c.contract_sha256 != expected {
            return Err(RsiError::IntegrityViolation(format!(
                "GoalContract '{}' digest mismatch: stored={}, computed={expected}",
                c.id, c.contract_sha256
            )));
        }
        let sig = c
            .owner_signature
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RsiError::IntegrityViolation(format!(
                    "GoalContract '{}' missing Owner signature",
                    c.id
                ))
            })?;
        self.vault.verify_owner_record(
            "goal-contract",
            &format!("{}:{}", c.id, c.contract_sha256),
            sig,
        )
    }
}

pub struct PortfolioAllocator;

impl PortfolioAllocator {
    /// Allocates `total_budget` across concurrent tasks using value-per-cost UCB1 bandit scoring
    /// while reserving a strict minimum floor fraction for `TaskKind::OneShot` tasks so
    /// long-running self-improvement cannot starve finite one-shot tasks.
    pub fn allocate(
        total_budget: f64,
        requests: &[PortfolioAllocationRequest],
        oneshot_reserve_fraction: f64,
    ) -> Vec<PortfolioAllocationDecision> {
        if requests.is_empty() || total_budget <= 0.0 {
            return Vec::new();
        }
        let total_trials: u64 = requests.iter().map(|r| r.trials).sum::<u64>().max(2);
        let has_oneshot = requests
            .iter()
            .any(|r| r.kind == TaskKind::OneShot && r.remaining_budget > 0.0);
        let reserve_pool = if has_oneshot {
            total_budget * oneshot_reserve_fraction.clamp(0.1, 0.5)
        } else {
            0.0
        };
        let bandit_pool = (total_budget - reserve_pool).max(0.0);

        let mut decisions: Vec<PortfolioAllocationDecision> = requests
            .iter()
            .map(|r| {
                let value_per_cost = if r.trials == 0 {
                    1_000.0
                } else {
                    let eff_cost = r.avg_cost.max(1e-6);
                    (r.total_gain / r.trials as f64) / eff_cost
                };
                let explore = (2.0 * (total_trials as f64).ln() / (r.trials.max(1) as f64)).sqrt();
                let ucb = value_per_cost + explore;
                PortfolioAllocationDecision {
                    task_id: r.task_id.clone(),
                    kind: r.kind,
                    allocated_budget: 0.0,
                    ucb_score: ucb.max(0.01),
                    reserved_floor_applied: false,
                }
            })
            .collect();

        // 1. Apply non-starvation reserve floor across OneShot tasks first.
        if reserve_pool > 0.0 {
            let oneshot_indices: Vec<usize> = requests
                .iter()
                .enumerate()
                .filter_map(|(i, r)| {
                    if r.kind == TaskKind::OneShot && r.remaining_budget > 0.0 {
                        Some(i)
                    } else {
                        None
                    }
                })
                .collect();
            let per_oneshot = reserve_pool / oneshot_indices.len() as f64;
            for idx in oneshot_indices {
                let cap = requests[idx].remaining_budget.max(0.0);
                let give = per_oneshot.min(cap);
                decisions[idx].allocated_budget += give;
                decisions[idx].reserved_floor_applied = true;
            }
        }

        // 2. Allocate bandit_pool proportionally to positive UCB scores, capped by remaining_budget.
        let mut rem_pool = bandit_pool
            + (reserve_pool - decisions.iter().map(|d| d.allocated_budget).sum::<f64>());
        if rem_pool > 0.0 {
            let total_score: f64 = requests
                .iter()
                .enumerate()
                .filter(|(i, r)| r.remaining_budget > decisions[*i].allocated_budget)
                .map(|(i, _)| decisions[i].ucb_score)
                .sum();
            if total_score > 0.0 {
                for (i, r) in requests.iter().enumerate() {
                    let headroom = (r.remaining_budget - decisions[i].allocated_budget).max(0.0);
                    let share = (rem_pool * (decisions[i].ucb_score / total_score)).min(headroom);
                    decisions[i].allocated_budget += share;
                }
                let allocated_now: f64 = decisions.iter().map(|d| d.allocated_budget).sum();
                rem_pool = (total_budget - allocated_now).max(0.0);
                let _ = rem_pool;
            }
        }

        decisions
    }
}
