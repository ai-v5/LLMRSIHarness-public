use crate::budget::BudgetManager;
use chrono::Utc;
use rsi_core::id::{new_goal_rev_id, new_harness_rev_id};
use rsi_core::{
    AcceptanceCriterion, CapabilityPolicy, DeliveryRequirement, EvaluationPolicySpec, GoalRevision,
    HarnessRevision, ImprovementPolicySpec, KnowledgePolicy, OperationState, OrganizationSpec,
    Principal, ResourceBudgetSpec, RevisionDisposition, RevisionImpactReport, RsiError,
    WorkItemStatus, WorkflowSpec,
};
use rsi_storage::SqliteStore;

#[derive(Clone)]
pub struct RevisionManager {
    store: SqliteStore,
}

impl RevisionManager {
    pub fn new(store: SqliteStore) -> Self {
        Self { store }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revise_goal(
        &self,
        task_id: &str,
        principal: &Principal,
        objective: String,
        constraints: Vec<String>,
        acceptance_criteria: Vec<AcceptanceCriterion>,
        delivery_requirements: Vec<DeliveryRequirement>,
        reason: String,
        disposition: RevisionDisposition,
        budget: &BudgetManager,
    ) -> Result<(GoalRevision, RevisionImpactReport), RsiError> {
        if !principal.is_owner() {
            return Err(RsiError::PermissionDenied(format!(
                "principal '{}' ({:?}) cannot revise user goal/acceptance/deliveries; Owner required",
                principal.id, principal.kind
            )));
        }
        let mut task = self.store.get_task(task_id)?;
        let prev = self.store.get_goal_revision(&task.current_goal_rev_id)?;
        let harness = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;

        let new_rev = GoalRevision {
            id: new_goal_rev_id(),
            task_id: task_id.to_string(),
            version: prev.version + 1,
            parent_rev_id: Some(prev.id.clone()),
            objective,
            constraints,
            acceptance_criteria,
            delivery_requirements,
            authorized_by: principal.id.clone(),
            reason,
            created_at: Utc::now(),
        };

        task.current_goal_rev_id = new_rev.id.clone();
        task.updated_at = Utc::now();

        let updated_wis =
            self.compute_work_item_updates(task_id, Some(&new_rev.id), None, disposition)?;
        self.store
            .atomic_commit_goal_revision(&task, &new_rev, &updated_wis)?;

        let report = self.build_impact_report(
            task_id,
            Some(new_rev.id.clone()),
            None,
            &harness,
            &updated_wis,
            budget,
        )?;
        Ok((new_rev, report))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revise_harness(
        &self,
        task_id: &str,
        principal: &Principal,
        organization: Option<OrganizationSpec>,
        workflow: Option<WorkflowSpec>,
        capabilities: Option<CapabilityPolicy>,
        resources: Option<ResourceBudgetSpec>,
        knowledge: Option<KnowledgePolicy>,
        evaluation: Option<EvaluationPolicySpec>,
        improvement: Option<ImprovementPolicySpec>,
        reason: String,
        disposition: RevisionDisposition,
        budget: &BudgetManager,
    ) -> Result<(HarnessRevision, RevisionImpactReport), RsiError> {
        let mut task = self.store.get_task(task_id)?;
        let prev = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;

        let new_org = organization.unwrap_or_else(|| prev.organization.clone());
        let new_wf = workflow.unwrap_or_else(|| prev.workflow.clone());
        let new_cap = capabilities.unwrap_or_else(|| prev.capabilities.clone());
        let new_res = resources.unwrap_or_else(|| prev.resources.clone());
        let new_kn = knowledge.unwrap_or_else(|| prev.knowledge.clone());
        let new_eval = evaluation.unwrap_or_else(|| prev.evaluation.clone());
        let new_imp = improvement.unwrap_or_else(|| prev.improvement.clone());

        if !principal.is_owner() {
            Self::ensure_no_privilege_expansion(
                &prev, &new_cap, &new_res, &new_kn, &new_eval, &new_imp, &new_wf,
            )?;
        }

        let new_rev = HarnessRevision {
            id: new_harness_rev_id(),
            task_id: task_id.to_string(),
            version: prev.version + 1,
            parent_rev_id: Some(prev.id.clone()),
            organization: new_org,
            workflow: new_wf,
            capabilities: new_cap,
            resources: new_res,
            knowledge: new_kn,
            evaluation: new_eval,
            improvement: new_imp,
            authorized_by: principal.id.clone(),
            reason,
            created_at: Utc::now(),
        };

        task.current_harness_rev_id = new_rev.id.clone();
        task.updated_at = Utc::now();

        let updated_wis =
            self.compute_work_item_updates(task_id, None, Some(&new_rev.id), disposition)?;
        self.store
            .atomic_commit_harness_revision(&task, &new_rev, &updated_wis)?;

        let report = self.build_impact_report(
            task_id,
            None,
            Some(new_rev.id.clone()),
            &new_rev,
            &updated_wis,
            budget,
        )?;
        Ok((new_rev, report))
    }

    fn ensure_no_privilege_expansion(
        prev: &HarnessRevision,
        new_cap: &CapabilityPolicy,
        new_res: &ResourceBudgetSpec,
        new_kn: &KnowledgePolicy,
        new_eval: &EvaluationPolicySpec,
        new_imp: &ImprovementPolicySpec,
        new_wf: &WorkflowSpec,
    ) -> Result<(), RsiError> {
        if (new_cap.allow_external_dispatch && !prev.capabilities.allow_external_dispatch)
            || (new_cap.allow_self_modification && !prev.capabilities.allow_self_modification)
            || new_cap
                .allowed_providers
                .iter()
                .any(|p| !prev.capabilities.allowed_providers.contains(p))
            || new_cap
                .allowed_tools
                .iter()
                .any(|t| !prev.capabilities.allowed_tools.contains(t))
        {
            return Err(RsiError::PermissionDenied(
                "non-owner principal cannot expand capabilities or allowed providers".to_string(),
            ));
        }
        if (new_kn.allow_cross_task_read && !prev.knowledge.allow_cross_task_read)
            || (new_kn.allow_export && !prev.knowledge.allow_export)
        {
            return Err(RsiError::PermissionDenied(
                "non-owner principal cannot widen knowledge sharing or export".to_string(),
            ));
        }
        if (prev.evaluation.protected_independent_acceptance
            && !new_eval.protected_independent_acceptance)
            || (prev.evaluation.protected_independent_acceptance
                && (new_eval.policy_rev_id != prev.evaluation.policy_rev_id
                    || new_eval.evaluator_id != prev.evaluation.evaluator_id))
            || (prev.workflow.require_review_before_accept && !new_wf.require_review_before_accept)
        {
            return Err(RsiError::PermissionDenied(
                "non-owner principal cannot weaken protected evaluation policy or review rules"
                    .to_string(),
            ));
        }
        if (new_imp.allow_proposals && !prev.improvement.allow_proposals)
            || (prev.improvement.require_controlled_switch && !new_imp.require_controlled_switch)
            || (new_imp.allow_auto_low_risk && !prev.improvement.allow_auto_low_risk)
        {
            return Err(RsiError::PermissionDenied(
                "non-owner principal cannot relax improvement/switch controls".to_string(),
            ));
        }
        fn raised_limit(old: Option<u64>, new: Option<u64>) -> bool {
            match (old, new) {
                (Some(_), None) => true,
                (Some(o), Some(n)) => n > o,
                _ => false,
            }
        }
        if raised_limit(prev.resources.max_tokens, new_res.max_tokens)
            || raised_limit(
                prev.resources.max_cost_usd_micros,
                new_res.max_cost_usd_micros,
            )
            || raised_limit(prev.resources.max_wall_ms, new_res.max_wall_ms)
            || raised_limit(prev.resources.max_gpu_ms, new_res.max_gpu_ms)
            || raised_limit(
                prev.resources.max_external_requests,
                new_res.max_external_requests,
            )
            || new_res.max_concurrency > prev.resources.max_concurrency
        {
            return Err(RsiError::PermissionDenied(
                "non-owner principal cannot increase budget or concurrency limits".to_string(),
            ));
        }
        Ok(())
    }

    fn compute_work_item_updates(
        &self,
        task_id: &str,
        new_goal_rev_id: Option<&str>,
        new_harness_rev_id: Option<&str>,
        disposition: RevisionDisposition,
    ) -> Result<Vec<rsi_core::WorkItem>, RsiError> {
        let work_items = self.store.list_work_items_for_task(task_id)?;
        let mut updated = Vec::new();

        for mut wi in work_items {
            if matches!(
                wi.status,
                WorkItemStatus::Accepted | WorkItemStatus::Cancelled
            ) {
                continue;
            }
            wi.version += 1;
            match disposition {
                RevisionDisposition::Continue => {
                    if let Some(hid) = new_harness_rev_id {
                        wi.harness_rev_id = hid.to_string();
                    }
                }
                RevisionDisposition::MigrateAtCheckpoint => {
                    if let Some(gid) = new_goal_rev_id {
                        wi.goal_rev_id = gid.to_string();
                    }
                    if let Some(hid) = new_harness_rev_id {
                        wi.harness_rev_id = hid.to_string();
                    }
                }
                RevisionDisposition::Pause => {
                    wi.status = WorkItemStatus::Paused;
                    wi.blocked_reason =
                        Some("paused by Goal/Harness revision disposition".to_string());
                }
                RevisionDisposition::Cancel => {
                    wi.status = WorkItemStatus::Cancelled;
                    wi.blocked_reason =
                        Some("cancelled by Goal/Harness revision disposition".to_string());
                }
                RevisionDisposition::Replan => {
                    if matches!(
                        wi.status,
                        WorkItemStatus::InProgress | WorkItemStatus::InReview
                    ) {
                        wi.status = WorkItemStatus::Blocked;
                        wi.blocked_reason =
                            Some("held for replan after revision change".to_string());
                    }
                    if let Some(gid) = new_goal_rev_id {
                        wi.goal_rev_id = gid.to_string();
                    }
                    if let Some(hid) = new_harness_rev_id {
                        wi.harness_rev_id = hid.to_string();
                    }
                }
            }
            wi.updated_at = Utc::now();
            updated.push(wi);
        }
        Ok(updated)
    }

    fn build_impact_report(
        &self,
        task_id: &str,
        new_goal_rev_id: Option<String>,
        new_harness_rev_id: Option<String>,
        active_harness: &HarnessRevision,
        updated_wis: &[rsi_core::WorkItem],
        budget: &BudgetManager,
    ) -> Result<RevisionImpactReport, RsiError> {
        let task = self.store.get_task(task_id)?;
        let evals = self.store.list_evaluations_for_task(task_id)?;
        let invalidated_evaluations = evals
            .into_iter()
            .filter(|e| {
                e.goal_rev_id != task.current_goal_rev_id
                    || e.eval_policy_rev_id != active_harness.evaluation.policy_rev_id
            })
            .map(|e| e.id)
            .collect();

        let unresolved_operations = self
            .store
            .list_operations(Some(task_id))?
            .into_iter()
            .filter(|op| {
                matches!(
                    op.state,
                    OperationState::Dispatching
                        | OperationState::Acknowledged
                        | OperationState::Running
                        | OperationState::Unknown
                        | OperationState::Unresolved
                )
            })
            .map(|op| op.id)
            .collect();

        let remaining_budget = budget.snapshot(task_id, &active_harness.resources)?;

        Ok(RevisionImpactReport {
            task_id: task_id.to_string(),
            new_goal_rev_id,
            new_harness_rev_id,
            affected_work_items: updated_wis.iter().map(|w| w.id.clone()).collect(),
            invalidated_evaluations,
            unresolved_operations,
            remaining_budget,
        })
    }
}
