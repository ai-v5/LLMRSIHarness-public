use chrono::{DateTime, Utc};
use rsi_core::{
    BudgetSnapshot, ExperimentRecord, GoalContract, RoleSpec, RsiError, Run, TargetLoopState,
    TargetVersion, Task, TaskBestPointer, WorkItem,
};
use serde::{Deserialize, Serialize};

pub const PRESENTER_SCHEMA_VERSION: &str = "rsi.presenter.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRoleAnnotation {
    pub role_or_agent: String,
    pub responsibility: String,
    pub current_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenterKpi {
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub delta: Option<String>,
    #[serde(default)]
    pub tone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenterSeries {
    pub name: String,
    pub values: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenterFlowNode {
    pub id: String,
    pub label: String,
    pub status: String,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenterFlowEdge {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PresenterSection {
    Table {
        title: String,
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Series {
        title: String,
        unit: String,
        labels: Vec<String>,
        series: Vec<PresenterSeries>,
    },
    Flow {
        title: String,
        nodes: Vec<PresenterFlowNode>,
        edges: Vec<PresenterFlowEdge>,
    },
    Callout {
        title: String,
        tone: String,
        body: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenterViewSpec {
    pub schema_version: String,
    pub task_id: String,
    pub domain_label: String,
    pub headline: String,
    pub summary_markdown: String,
    #[serde(default)]
    pub agent_annotations: Vec<AgentRoleAnnotation>,
    #[serde(default)]
    pub kpis: Vec<PresenterKpi>,
    #[serde(default)]
    pub sections: Vec<PresenterSection>,
    pub updated_at: DateTime<Utc>,
}

impl PresenterViewSpec {
    pub fn validate(&self) -> Result<(), RsiError> {
        if self.schema_version != PRESENTER_SCHEMA_VERSION {
            return Err(RsiError::InvalidInput(format!(
                "PresenterViewSpec.schema_version '{}' != '{}'",
                self.schema_version, PRESENTER_SCHEMA_VERSION
            )));
        }
        if self.task_id.trim().is_empty() {
            return Err(RsiError::InvalidInput(
                "PresenterViewSpec.task_id must be non-empty".to_string(),
            ));
        }
        if self.headline.trim().is_empty() {
            return Err(RsiError::InvalidInput(
                "PresenterViewSpec.headline must be non-empty".to_string(),
            ));
        }
        for sec in &self.sections {
            match sec {
                PresenterSection::Table { title, columns, .. } => {
                    if title.trim().is_empty() || columns.is_empty() {
                        return Err(RsiError::InvalidInput(
                            "PresenterSection::Table requires non-empty title and columns"
                                .to_string(),
                        ));
                    }
                }
                PresenterSection::Series {
                    title,
                    labels,
                    series,
                    ..
                } => {
                    if title.trim().is_empty() || series.is_empty() {
                        return Err(RsiError::InvalidInput(
                            "PresenterSection::Series requires non-empty title and series"
                                .to_string(),
                        ));
                    }
                    if !labels.is_empty() && series.iter().any(|s| s.values.len() != labels.len()) {
                        return Err(RsiError::InvalidInput(
                            "PresenterSection::Series values length must match labels length"
                                .to_string(),
                        ));
                    }
                }
                PresenterSection::Flow { title, nodes, .. } => {
                    if title.trim().is_empty() || nodes.is_empty() {
                        return Err(RsiError::InvalidInput(
                            "PresenterSection::Flow requires non-empty title and nodes".to_string(),
                        ));
                    }
                }
                PresenterSection::Callout { title, body, .. } => {
                    if title.trim().is_empty() || body.trim().is_empty() {
                        return Err(RsiError::InvalidInput(
                            "PresenterSection::Callout requires non-empty title and body"
                                .to_string(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

pub fn default_presenter_role_spec() -> RoleSpec {
    RoleSpec {
        role_id: "presenter".to_string(),
        responsibilities: vec![
            "Translate technical RSI task progress, agent relationships, and domain metrics into a domain-agnostic PresenterViewSpec (`dashboard-view.json`)".to_string(),
        ],
        allowed_actions: vec!["read_task_snapshot".to_string(), "publish_view".to_string()],
        independent_reviewer: false,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn synthesize_default_presenter_spec(
    task: &Task,
    contract: Option<&GoalContract>,
    pointer: Option<&TaskBestPointer>,
    loop_state: Option<&TargetLoopState>,
    work_items: &[WorkItem],
    runs: &[Run],
    versions: &[TargetVersion],
    experiments: &[ExperimentRecord],
    budget: Option<&BudgetSnapshot>,
) -> PresenterViewSpec {
    let domain_label = pointer
        .map(|p| p.domain_pack_id.clone())
        .or_else(|| contract.map(|c| format!("{:?}", c.target_type)))
        .unwrap_or_else(|| format!("{:?}", task.kind));
    let phase_str = loop_state
        .map(|s| format!("{:?}", s.phase))
        .unwrap_or_else(|| format!("{:?}", task.status));
    let gen_str = pointer
        .map(|p| {
            format!(
                "gen {} (confirmed {})",
                p.generation, p.confirmed_gain_generations
            )
        })
        .unwrap_or_else(|| "no-target-pointer".to_string());
    let latest_exp = experiments.last();
    let best_gain_pct = latest_exp
        .map(|e| format!("{:+.2}%", e.relative_gain * 100.0))
        .unwrap_or_else(|| "n/a".to_string());

    let mut kpis = vec![
        PresenterKpi {
            label: "Task Status".into(),
            value: format!("{:?}", task.status),
            unit: None,
            delta: Some(phase_str.clone()),
            tone: "info".into(),
        },
        PresenterKpi {
            label: "Best Generation".into(),
            value: gen_str,
            unit: None,
            delta: latest_exp.map(|_e| format!("latest {best_gain_pct}")),
            tone: if pointer.is_some_and(|p| p.confirmed_gain_generations > 0) {
                "good".into()
            } else {
                "neutral".into()
            },
        },
        PresenterKpi {
            label: "Work Items / Runs".into(),
            value: format!("{} / {}", work_items.len(), runs.len()),
            unit: None,
            delta: Some(format!("{} versions", versions.len())),
            tone: "neutral".into(),
        },
    ];
    if let Some(b) = budget {
        let tok = match b.tokens_limit {
            Some(lim) => format!("{} / {lim}", b.tokens_used),
            None => format!("{}", b.tokens_used),
        };
        kpis.push(PresenterKpi {
            label: "Token Usage".into(),
            value: tok,
            unit: Some("tokens".into()),
            delta: Some(format!("ext_req={}", b.external_requests_used)),
            tone: "neutral".into(),
        });
    }

    let mut sections = Vec::new();
    sections.push(PresenterSection::Callout {
        title: "Task Objective & Execution State".into(),
        tone: if loop_state
            .and_then(|s| s.stop_reason.as_deref())
            .is_some_and(|r| r.contains("budget") || r.contains("awaiting"))
        {
            "warn".into()
        } else {
            "info".into()
        },
        body: format!(
            "Objective: {} | Phase: {}{}",
            contract
                .map(|c| c.normalized_objective.as_str())
                .unwrap_or("See Task / GoalRevision"),
            phase_str,
            loop_state
                .and_then(|s| s.stop_reason.as_deref())
                .map(|r| format!(" | stop_reason={r}"))
                .unwrap_or_default()
        ),
    });

    if let Some(ls) = loop_state.filter(|s| s.infinite_mode) {
        let wake_lbl = ls
            .next_wake_at
            .map(|w| w.to_rfc3339())
            .unwrap_or_else(|| "none".to_string());
        let decision_lbl = ls
            .last_wake_decision
            .map(|d| format!("{d:?}"))
            .unwrap_or_else(|| "none".to_string());
        kpis.push(PresenterKpi {
            label: "Infinite Mode".into(),
            value: format!("{} cycles / {} rests", ls.cycles_completed, ls.rest_cycles),
            unit: None,
            delta: Some(format!("wake: {decision_lbl}")),
            tone: "info".into(),
        });
        sections.push(PresenterSection::Callout {
            title: "Infinite Mode & Rest Schedule".into(),
            tone: if ls.next_wake_at.is_some() {
                "warn".into()
            } else {
                "info".into()
            },
            body: format!(
                "Phase: {} | Rest interval: {}s | Next wake: {} | Last wake decision: {} ({})",
                phase_str,
                ls.rest_duration_secs.unwrap_or(0),
                wake_lbl,
                decision_lbl,
                ls.last_wake_reason.as_deref().unwrap_or("n/a")
            ),
        });
    }

    if !experiments.is_empty() {
        let labels: Vec<String> = experiments
            .iter()
            .enumerate()
            .map(|(i, _)| format!("#{}", i + 1))
            .collect();
        let metric_name = experiments
            .last()
            .map(|e| e.primary_metric_name.clone())
            .unwrap_or_else(|| "metric".into());
        let unit = experiments
            .last()
            .map(|e| e.unit.clone())
            .unwrap_or_default();
        sections.push(PresenterSection::Series {
            title: format!("Experiment Trajectory ({metric_name})"),
            unit,
            labels,
            series: vec![
                PresenterSeries {
                    name: "Baseline".into(),
                    values: experiments.iter().map(|e| e.baseline_median).collect(),
                },
                PresenterSeries {
                    name: "Candidate".into(),
                    values: experiments.iter().map(|e| e.candidate_median).collect(),
                },
            ],
        });
        sections.push(PresenterSection::Table {
            title: "Evaluated Candidates".into(),
            columns: vec![
                "Version".into(),
                "Base".into(),
                "Cand".into(),
                "Gain".into(),
                "Holdout".into(),
                "Verdict".into(),
            ],
            rows: experiments
                .iter()
                .rev()
                .take(8)
                .map(|e| {
                    vec![
                        e.candidate_version_id.clone(),
                        format!("{:.4}", e.baseline_median),
                        format!("{:.4}", e.candidate_median),
                        format!("{:+.2}%", e.relative_gain * 100.0),
                        if e.holdout_passed {
                            "pass".into()
                        } else {
                            "fail".into()
                        },
                        format!("{:?}", e.verdict),
                    ]
                })
                .collect(),
        });
    } else if !work_items.is_empty() {
        sections.push(PresenterSection::Table {
            title: "Work Items".into(),
            columns: vec![
                "Local ID".into(),
                "Title".into(),
                "Role".into(),
                "Status".into(),
            ],
            rows: work_items
                .iter()
                .rev()
                .take(8)
                .map(|w| {
                    vec![
                        w.local_id.clone(),
                        w.title.clone(),
                        w.role_id.clone(),
                        format!("{:?}", w.status),
                    ]
                })
                .collect(),
        });
    }

    sections.push(PresenterSection::Flow {
        title: "Control Plane Loop".into(),
        nodes: vec![
            PresenterFlowNode {
                id: "owner".into(),
                label: "Owner / GoalContract".into(),
                status: contract
                    .map(|c| format!("{:?}", c.status))
                    .unwrap_or_else(|| "Unbound".into()),
                detail: contract.map(|c| c.id.clone()),
            },
            PresenterFlowNode {
                id: "worker".into(),
                label: "Generator Agent".into(),
                status: phase_str.clone(),
                detail: Some(format!("{} runs", runs.len())),
            },
            PresenterFlowNode {
                id: "eval".into(),
                label: "Trusted Kernel / Eval".into(),
                status: format!("{} experiments", experiments.len()),
                detail: pointer.map(|p| p.active_best_version_id.clone()),
            },
            PresenterFlowNode {
                id: "presenter".into(),
                label: "Presenter View".into(),
                status: "Auto Synthesized".into(),
                detail: Some("Publish dashboard-view.json to customize".into()),
            },
        ],
        edges: vec![
            PresenterFlowEdge {
                from: "owner".into(),
                to: "worker".into(),
                label: Some("GoalContract".into()),
            },
            PresenterFlowEdge {
                from: "worker".into(),
                to: "eval".into(),
                label: Some("Candidate".into()),
            },
            PresenterFlowEdge {
                from: "eval".into(),
                to: "presenter".into(),
                label: Some("Audit + Evidence".into()),
            },
        ],
    });

    PresenterViewSpec {
        schema_version: PRESENTER_SCHEMA_VERSION.to_string(),
        task_id: task.id.clone(),
        domain_label,
        headline: format!("{} — {}", task.id, task.title),
        summary_markdown: format!(
            "Auto-synthesized view for task **{}** (`{}` / `{:?}`). Best version: `{}`.",
            task.id,
            phase_str,
            task.kind,
            pointer
                .map(|p| p.active_best_version_id.as_str())
                .unwrap_or("none")
        ),
        agent_annotations: vec![
            AgentRoleAnnotation {
                role_or_agent: "owner".into(),
                responsibility: "Owns GoalContract bounds, HoldoutVault, and high-risk approvals"
                    .into(),
                current_status: "trusted_authority".into(),
            },
            AgentRoleAnnotation {
                role_or_agent: "implementer".into(),
                responsibility: "Generates candidate revisions inside assigned isolated workspaces"
                    .into(),
                current_status: phase_str,
            },
            AgentRoleAnnotation {
                role_or_agent: "presenter".into(),
                responsibility: "Publishes human-readable domain view spec (dashboard-view.json)"
                    .into(),
                current_status: "fallback_auto_synthesized".into(),
            },
        ],
        kpis,
        sections,
        updated_at: Utc::now(),
    }
}
