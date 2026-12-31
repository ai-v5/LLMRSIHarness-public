use crate::domain::{Evaluation, EvaluationVerdict, WorkItem, WorkItemStatus};
use crate::error::RsiError;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DependencyReadiness {
    Ready,
    Waiting,
    BlockedByCancelled(String),
    BlockedByStaleGoal(String),
}

/// Validates that the dependency graph across work items is acyclic.
/// `edges` maps `work_item_id -> Vec<dependency_id>`.
pub fn validate_acyclic(edges: &HashMap<String, Vec<String>>) -> Result<(), RsiError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum VisitState {
        Visiting,
        Visited,
    }

    fn dfs(
        node: &str,
        edges: &HashMap<String, Vec<String>>,
        state: &mut HashMap<String, VisitState>,
    ) -> Result<(), RsiError> {
        if let Some(s) = state.get(node) {
            return match s {
                VisitState::Visiting => Err(RsiError::DependencyCycle(node.to_string())),
                VisitState::Visited => Ok(()),
            };
        }
        state.insert(node.to_string(), VisitState::Visiting);
        if let Some(deps) = edges.get(node) {
            for dep in deps {
                dfs(dep, edges, state)?;
            }
        }
        state.insert(node.to_string(), VisitState::Visited);
        Ok(())
    }

    let mut state = HashMap::new();
    for node in edges.keys() {
        dfs(node, edges, &mut state)?;
    }
    Ok(())
}

/// Validates that adding `new_item_id` with `new_deps` to `existing` work items
/// introduces no cycles and references no unknown dependencies.
pub fn validate_work_item_dependencies(
    existing: &[WorkItem],
    new_item_id: &str,
    new_deps: &[String],
) -> Result<(), RsiError> {
    let mut known: HashSet<&str> = existing.iter().map(|w| w.id.as_str()).collect();
    known.insert(new_item_id);

    for dep in new_deps {
        if !known.contains(dep.as_str()) {
            return Err(RsiError::NotFound {
                entity: "WorkItem dependency",
                id: dep.clone(),
            });
        }
    }

    let mut edges: HashMap<String, Vec<String>> = existing
        .iter()
        .map(|w| (w.id.clone(), w.dependencies.clone()))
        .collect();
    edges.insert(new_item_id.to_string(), new_deps.to_vec());
    validate_acyclic(&edges)
}

/// Evaluates whether all dependencies of `item` are satisfied under `item.goal_rev_id`
/// and `active_eval_policy_rev_id`. Old-goal Accepted dependencies do NOT automatically
/// unlock new-goal downstream items unless explicitly re-evaluated and Accepted for the new goal.
pub fn evaluate_dependency_state(
    item: &WorkItem,
    all_items: &HashMap<String, WorkItem>,
    evaluations: &[Evaluation],
    active_eval_policy_rev_id: &str,
) -> DependencyReadiness {
    for dep_id in &item.dependencies {
        let Some(dep) = all_items.get(dep_id) else {
            return DependencyReadiness::Waiting;
        };
        if dep.status == WorkItemStatus::Cancelled {
            return DependencyReadiness::BlockedByCancelled(dep.id.clone());
        }
        let effective_dep = if dep.status == WorkItemStatus::Accepted {
            dep
        } else if dep.status == WorkItemStatus::Rejected {
            match all_items.values().find(|w| {
                w.parent_work_item_id.as_deref() == Some(dep.id.as_str())
                    && w.goal_rev_id == item.goal_rev_id
                    && w.status == WorkItemStatus::Accepted
            }) {
                Some(rework_ok) => rework_ok,
                None => return DependencyReadiness::Waiting,
            }
        } else {
            return DependencyReadiness::Waiting;
        };
        if effective_dep.goal_rev_id != item.goal_rev_id {
            let latest_cross_eval = evaluations
                .iter()
                .filter(|e| {
                    e.work_item_id == effective_dep.id
                        && e.goal_rev_id == item.goal_rev_id
                        && e.eval_policy_rev_id == active_eval_policy_rev_id
                })
                .max_by_key(|e| e.created_at);
            if !matches!(latest_cross_eval, Some(e) if e.verdict == EvaluationVerdict::Accepted) {
                return DependencyReadiness::BlockedByStaleGoal(effective_dep.id.clone());
            }
        } else {
            let latest_eval = evaluations
                .iter()
                .filter(|e| {
                    e.work_item_id == effective_dep.id
                        && e.goal_rev_id == item.goal_rev_id
                        && e.eval_policy_rev_id == active_eval_policy_rev_id
                })
                .max_by_key(|e| e.created_at);
            if matches!(latest_eval, Some(e) if e.verdict != EvaluationVerdict::Accepted) {
                return DependencyReadiness::Waiting;
            }
        }
    }
    DependencyReadiness::Ready
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{AcceptanceStage, DeliveryStatus, EvaluationKind, ResourceUsage};
    use chrono::Utc;

    fn dummy_item(id: &str, goal: &str, status: WorkItemStatus, deps: Vec<String>) -> WorkItem {
        let now = Utc::now();
        WorkItem {
            id: id.into(),
            local_id: id.into(),
            task_id: "T1".into(),
            goal_rev_id: goal.into(),
            harness_rev_id: "h1".into(),
            version: 1,
            title: id.into(),
            description: id.into(),
            working_rules_range: None,
            role_id: "impl".into(),
            assigned_agent_id: None,
            claimed_run_id: None,
            parent_work_item_id: None,
            operation_intent_id: None,
            workspace_dir: None,
            status,
            acceptance_stage: AcceptanceStage::PendingArtifact,
            delivery_status: DeliveryStatus::NotRequired,
            delivered_location: None,
            delivered_version: None,
            deliveries: vec![],
            dependencies: deps,
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: ResourceUsage::default(),
            blocked_reason: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn detects_dependency_cycle() {
        let mut edges = HashMap::new();
        edges.insert("A".into(), vec!["B".into()]);
        edges.insert("B".into(), vec!["C".into()]);
        edges.insert("C".into(), vec!["A".into()]);
        let err = validate_acyclic(&edges).unwrap_err();
        assert!(matches!(err, RsiError::DependencyCycle(_)));
    }

    #[test]
    fn stale_goal_and_cancelled_dependencies_block_downstream() {
        let w1 = dummy_item("W1", "grev_1", WorkItemStatus::Accepted, vec![]);
        let w2 = dummy_item("W2", "grev_2", WorkItemStatus::Planned, vec!["W1".into()]);
        let map = HashMap::from([("W1".into(), w1), ("W2".into(), w2.clone())]);

        assert_eq!(
            evaluate_dependency_state(&w2, &map, &[], "epol_v1"),
            DependencyReadiness::BlockedByStaleGoal("W1".into())
        );

        let re_eval = Evaluation {
            id: "eval_1".into(),
            task_id: "T1".into(),
            work_item_id: "W1".into(),
            goal_rev_id: "grev_2".into(),
            eval_policy_rev_id: "epol_v1".into(),
            evaluator_id: "eval".into(),
            producer_agent_id: None,
            kind: EvaluationKind::WorkItemAcceptance,
            artifact_ids: vec![],
            evidence_ids: vec![],
            verdict: EvaluationVerdict::Accepted,
            coverage_scope: "c".into(),
            limitations: vec![],
            rationale: "ok".into(),
            reused_from_eval_id: None,
            created_at: Utc::now(),
        };
        assert_eq!(
            evaluate_dependency_state(&w2, &map, &[re_eval], "epol_v1"),
            DependencyReadiness::Ready
        );

        let w1_cancel = dummy_item("W1", "grev_2", WorkItemStatus::Cancelled, vec![]);
        let map_cancel = HashMap::from([("W1".into(), w1_cancel), ("W2".into(), w2.clone())]);
        assert_eq!(
            evaluate_dependency_state(&w2, &map_cancel, &[], "epol_v1"),
            DependencyReadiness::BlockedByCancelled("W1".into())
        );
    }
}
