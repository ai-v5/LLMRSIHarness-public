use chrono::Utc;
use rsi_core::id::{new_evidence_id, new_run_id, sha256_hex};
use rsi_core::{
    AcceptanceCriterion, AccessScope, ArtifactKind, DeliveryRequirement, DeliveryStatus,
    EnvironmentSnapshot, EvaluationVerdict, Evidence, EvidenceOrigin, ExecutionOutcome,
    ExpectedArtifactSpec, ImprovementLevel, KnowledgeCategory, LeaseMode, MetricValue,
    OperationState, Principal, ProposalStatus, ReleaseState, ResourceBudgetSpec, ResourceRequest,
    ResourceUsage, RevisionDisposition, RoleSpec, RsiError, RunStatus, SessionStatus, TaskKind,
    TaskStatus, VerificationStatus, WorkItemStatus,
};
use rsi_evaluation::{
    AcceptanceEngine, FilesystemDeliveryVerifier, KernelArtifactChecksumVerifier,
};
use rsi_protocol::{CapabilityState, Provider, RemoteOpObservation};
use rsi_providers::{
    AntigravityProvider, CodexCliProvider, DshConfig, DshProvider, FaultInjectingProvider,
    FaultMode, JsonRpcStdioProvider, LocalCommandProvider, ProviderRegistry, SharedRemoteSink,
    TestDoubleProvider, WorkDoubleBehavior,
};
use rsi_runtime::{
    AddWorkItemParams, CandidateEvalSpec, CreateTaskParams, DispatchCrashHook, RuntimeKernel,
    ShadowGuard,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::Notify;

fn base_task_params(id: &str, kind: TaskKind, priority: u32) -> CreateTaskParams {
    CreateTaskParams {
        id: id.to_string(),
        title: format!("Task {id}"),
        kind,
        priority,
        objective: format!("Objective for {id}"),
        constraints: vec!["No private leaks".to_string()],
        acceptance_criteria: vec![AcceptanceCriterion {
            id: "C1".to_string(),
            description: "Artifact & verified evidence required".to_string(),
            min_evidence_origin: EvidenceOrigin::Simulated,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: Default::default(),
        }],
        delivery_requirements: vec![],
        roles: vec![RoleSpec {
            role_id: "implementer".to_string(),
            responsibilities: vec!["deliver".to_string()],
            allowed_actions: vec!["execute".to_string()],
            independent_reviewer: false,
        }],
        allowed_providers: vec!["test-double".to_string()],
        allow_external_dispatch: true,
        allow_self_modification: id == "TASK-000",
        allow_proposals: id == "TASK-000",
        resources: ResourceBudgetSpec {
            max_tokens: Some(10_000),
            max_cost_usd_micros: Some(1_000_000),
            max_wall_ms: Some(120_000),
            max_gpu_ms: None,
            max_external_requests: Some(10),
            max_concurrency: 4,
            block_on_unknown_usage: false,
        },
        access_scope: AccessScope::TaskPrivate(id.to_string()),
        allow_cross_task_read: false,
        allow_export: false,
        authorized_by: "owner".to_string(),
        reason: "M0 test setup".to_string(),
    }
}

fn reviewer() -> Principal {
    Principal::owner("reviewer-owner")
}

fn owner() -> Principal {
    Principal::owner("owner")
}

fn verify_and_accept_all_for_task(
    kernel: &RuntimeKernel,
    task_id: &str,
    criterion_id: Option<&str>,
) {
    let verifier = KernelArtifactChecksumVerifier;
    let rev = reviewer();
    for wi in kernel.store.list_work_items_for_task(task_id).unwrap() {
        if wi.status == WorkItemStatus::InReview {
            for ev in kernel.store.list_evidences_for_work_item(&wi.id).unwrap() {
                if ev.verification != VerificationStatus::Verified {
                    kernel
                        .verify_evidence(
                            &ev.id,
                            criterion_id.or(ev.criterion_id.as_deref()),
                            &rev,
                            &verifier,
                        )
                        .unwrap();
                }
            }
            kernel.evaluate_work_item(&wi.id, &rev).unwrap();
        }
    }
    kernel.scheduler.refresh_ready_work_items().unwrap();
}

fn find_compiled_bin(name: &str, pkg: &str, bin: &str) -> PathBuf {
    let current_exe = std::env::current_exe().unwrap();
    let target_debug_dir = current_exe.parent().unwrap().parent().unwrap();
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let path = target_debug_dir.join(exe_name);
    if !path.exists() {
        let status = std::process::Command::new("cargo")
            .args(["build", "--offline", "-p", pkg, "--bin", bin])
            .status()
            .unwrap();
        assert!(status.success());
    }
    assert!(path.exists(), "expected binary at {}", path.display());
    path
}

#[tokio::test]
async fn m0_01_create_tasks_and_restart() {
    let dir = TempDir::new().unwrap();
    let (goal_000_id, harness_000_id);
    {
        let kernel = RuntimeKernel::open(dir.path()).unwrap();
        let t0 = kernel
            .create_task(base_task_params("TASK-000", TaskKind::LongRunning, 100))
            .unwrap();
        goal_000_id = t0.current_goal_rev_id.clone();
        harness_000_id = t0.current_harness_rev_id.clone();

        kernel
            .create_task(base_task_params("TASK-ONE", TaskKind::OneShot, 50))
            .unwrap();

        kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("W1".into()),
                task_id: "TASK-000".into(),
                title: "Self-improvement item".into(),
                description: "Work on V1".into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .unwrap();
        kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("W1".into()),
                task_id: "TASK-ONE".into(),
                title: "One-shot item".into(),
                description: "Complete bounded task".into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .unwrap();
    }

    let reopened = RuntimeKernel::open(dir.path()).unwrap();
    assert_eq!(reopened.last_recovery.schema_version, "2");

    let t0 = reopened.store.get_task("TASK-000").unwrap();
    let t1 = reopened.store.get_task("TASK-ONE").unwrap();
    assert_eq!(t0.current_goal_rev_id, goal_000_id);
    assert_eq!(t0.current_harness_rev_id, harness_000_id);
    assert_ne!(t0.current_goal_rev_id, t1.current_goal_rev_id);

    let w0 = reopened.store.list_work_items_for_task("TASK-000").unwrap();
    let w1 = reopened.store.list_work_items_for_task("TASK-ONE").unwrap();
    assert_eq!(w0.len(), 1);
    assert_eq!(w1.len(), 1);
    assert_ne!(w0[0].id, w1[0].id);
    assert_eq!(w0[0].local_id, "W1");
    assert_eq!(w1[0].local_id, "W1");
}

#[tokio::test]
async fn m0_02_parallel_independent_work_conflict_coordination_and_dependency() {
    let dir = TempDir::new().unwrap();
    let sim = Arc::new(TestDoubleProvider::new("test-double"));
    sim.set_default_behavior(WorkDoubleBehavior::Normal {
        delay_ms: 150,
        criterion_id: Some("C1".into()),
        artifact_name: "deliverable.txt".into(),
        artifact_version: "1.0.0".into(),
        tested_version: "1.0.0".into(),
        claimed_delivery_target: None,
        tokens: 100,
        cost_usd_micros: 100,
    });
    let registry = ProviderRegistry::new();
    registry.register(sim);

    let kernel = RuntimeKernel::open_with_providers(dir.path(), registry).unwrap();
    kernel
        .create_task(base_task_params("TASK-PAR", TaskKind::OneShot, 50))
        .unwrap();
    kernel
        .register_agent(
            Some("agt_par".into()),
            "par-worker",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    for (local_id, scope, deps) in [
        ("W1", "repo:public/worktree-a", vec![]),
        ("W2", "repo:public/worktree-b", vec![]),
        ("W3", "repo:public/worktree-a", vec![]),
        (
            "W4",
            "repo:public/integration",
            vec!["W1".into(), "W2".into()],
        ),
    ] {
        kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some(local_id.into()),
                task_id: "TASK-PAR".into(),
                title: local_id.into(),
                description: format!("Work {local_id}"),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: deps,
                resource_requests: vec![ResourceRequest {
                    resource_id: "repo".into(),
                    scope: scope.into(),
                    mode: LeaseMode::ExclusiveWrite,
                    ttl_ms: 10_000,
                }],
                expected_artifacts: vec![ExpectedArtifactSpec {
                    name: "deliverable.txt".into(),
                    kind: ArtifactKind::Report,
                    required_version: "1.0.0".into(),
                    delivery_target: None,
                }],
                acceptance_criterion_ids: vec!["C1".into()],
                estimated_usage: None,
            })
            .unwrap();
    }

    let rep1 = kernel.scheduler.tick().await.unwrap();
    assert_eq!(rep1.review_ready_work_items.len(), 2);
    verify_and_accept_all_for_task(&kernel, "TASK-PAR", Some("C1"));

    let w1 = kernel
        .store
        .get_work_item_by_local_id("TASK-PAR", "W1")
        .unwrap();
    let w2 = kernel
        .store
        .get_work_item_by_local_id("TASK-PAR", "W2")
        .unwrap();
    let w3 = kernel
        .store
        .get_work_item_by_local_id("TASK-PAR", "W3")
        .unwrap();
    let w4 = kernel
        .store
        .get_work_item_by_local_id("TASK-PAR", "W4")
        .unwrap();
    assert_eq!(w1.status, WorkItemStatus::Accepted);
    assert_eq!(w2.status, WorkItemStatus::Accepted);
    assert_eq!(w4.status, WorkItemStatus::Ready);

    let rep2 = kernel.scheduler.tick().await.unwrap();
    assert_eq!(rep2.review_ready_work_items.len(), 2);
    verify_and_accept_all_for_task(&kernel, "TASK-PAR", Some("C1"));

    let runs = kernel.store.list_runs_for_task("TASK-PAR").unwrap();
    let r1 = runs.iter().find(|r| r.work_item_id == w1.id).unwrap();
    let r2 = runs.iter().find(|r| r.work_item_id == w2.id).unwrap();
    let r3 = runs.iter().find(|r| r.work_item_id == w3.id).unwrap();
    let r4 = runs.iter().find(|r| r.work_item_id == w4.id).unwrap();

    assert!(r1.started_at < r2.finished_at.unwrap() && r2.started_at < r1.finished_at.unwrap());
    assert!(r3.started_at >= r1.finished_at.unwrap());
    assert!(r4.started_at >= r1.finished_at.unwrap() && r4.started_at >= r2.finished_at.unwrap());
}

#[tokio::test]
async fn m0_03_waiting_task_does_not_block_ready_task_and_respects_budget_capacity() {
    let dir = TempDir::new().unwrap();
    let kernel = RuntimeKernel::open(dir.path()).unwrap();
    kernel
        .leases
        .configure_shared_capacity("gpu-slot", 2)
        .unwrap();

    kernel
        .create_task(base_task_params("TASK-WAIT", TaskKind::LongRunning, 100))
        .unwrap();
    kernel
        .create_task(base_task_params("TASK-READY", TaskKind::OneShot, 10))
        .unwrap();

    kernel
        .register_agent(
            Some("agt_sim".into()),
            "sim",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    let wi_wait = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_WAIT".into()),
            task_id: "TASK-WAIT".into(),
            title: "Needs 3 GPU slots".into(),
            description: "Blocked on capacity".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![ResourceRequest {
                resource_id: "gpu-slot".into(),
                scope: "cluster".into(),
                mode: LeaseMode::Capacity(3),
                ttl_ms: 10_000,
            }],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let wi_ready = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_READY".into()),
            task_id: "TASK-READY".into(),
            title: "Needs 1 GPU slot".into(),
            description: "Should proceed immediately".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![ResourceRequest {
                resource_id: "gpu-slot".into(),
                scope: "cluster".into(),
                mode: LeaseMode::Capacity(1),
                ttl_ms: 10_000,
            }],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "deliverable.txt".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();

    let rep = kernel.scheduler.tick().await.unwrap();
    assert!(rep.review_ready_work_items.contains(&wi_ready.id));
    assert!(!rep.review_ready_work_items.contains(&wi_wait.id));
    assert!(rep
        .skipped_due_to_conflict_or_budget
        .iter()
        .any(|s| s.contains(&wi_wait.id)));

    verify_and_accept_all_for_task(&kernel, "TASK-READY", Some("C1"));
    kernel.complete_oneshot_task("TASK-READY").unwrap();
    assert_eq!(
        kernel.store.get_task("TASK-READY").unwrap().status,
        TaskStatus::Completed
    );
}

#[tokio::test]
async fn m0_04_real_process_provider_and_honest_backend_probe() {
    let plugin_path = find_compiled_bin("rsi-echo-plugin", "rsi-providers", "rsi-echo-plugin");
    let dir = TempDir::new().unwrap();
    let registry = ProviderRegistry::with_defaults();
    registry.register(Arc::new(JsonRpcStdioProvider::new(
        "jsonrpc-echo",
        &plugin_path,
        vec![],
    )));

    let local_cmd = if cfg!(windows) {
        LocalCommandProvider::new(
            "local-cmd",
            r"C:\Windows\System32\cmd.exe",
            vec!["/C".into(), "echo".into(), "rsi-real-cmd-ok".into()],
            None,
            Duration::from_secs(5),
        )
    } else {
        LocalCommandProvider::new(
            "local-cmd",
            "/bin/echo",
            vec!["rsi-real-cmd-ok".into()],
            None,
            Duration::from_secs(5),
        )
    };
    registry.register(Arc::new(local_cmd));

    let kernel = RuntimeKernel::open_with_providers(dir.path(), registry).unwrap();
    let mut params = base_task_params("TASK-REAL", TaskKind::OneShot, 50);
    params.allowed_providers = vec!["jsonrpc-echo".into(), "local-cmd".into()];
    params.acceptance_criteria = vec![AcceptanceCriterion {
        id: "C-OBS".into(),
        description: "Must have real Observed evidence".into(),
        min_evidence_origin: EvidenceOrigin::Observed,
        requires_verified: true,
        requires_independent_review: true,
        verification_kind: Default::default(),
    }];
    kernel.create_task(params).unwrap();

    kernel
        .register_agent(
            Some("agt_rpc".into()),
            "rpc-worker",
            "jsonrpc-echo",
            vec!["rpc-role".into()],
        )
        .unwrap();
    kernel
        .register_agent(
            Some("agt_cmd".into()),
            "cmd-worker",
            "local-cmd",
            vec!["cmd-role".into()],
        )
        .unwrap();

    kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_RPC".into()),
            task_id: "TASK-REAL".into(),
            title: "Run JSON-RPC plugin".into(),
            description: "Real external plugin process".into(),
            role_id: "rpc-role".into(),
            assigned_agent_id: Some("agt_rpc".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "echo-plugin-result.json".into(),
                kind: ArtifactKind::RawResult,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C-OBS".into()],
            estimated_usage: None,
        })
        .unwrap();

    kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_CMD".into()),
            task_id: "TASK-REAL".into(),
            title: "Run local OS command".into(),
            description: "Real OS command execution".into(),
            role_id: "cmd-role".into(),
            assigned_agent_id: Some("agt_cmd".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "command-output.log".into(),
                kind: ArtifactKind::Log,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C-OBS".into()],
            estimated_usage: None,
        })
        .unwrap();

    let rep = kernel.scheduler.tick().await.unwrap();
    assert_eq!(rep.review_ready_work_items.len(), 2);
    verify_and_accept_all_for_task(&kernel, "TASK-REAL", Some("C-OBS"));

    let items = kernel.store.list_work_items_for_task("TASK-REAL").unwrap();
    let w_cmd = items.iter().find(|w| w.local_id == "W_CMD").unwrap();
    let w_rpc = items.iter().find(|w| w.local_id == "W_RPC").unwrap();
    assert_eq!(w_cmd.status, WorkItemStatus::Accepted);
    // ExternalPlugin reports are classified Estimated and cannot satisfy Observed criteria without kernel evaluation.
    assert_eq!(w_rpc.status, WorkItemStatus::Rejected);

    let matrix = kernel.evidence_matrix("TASK-REAL").unwrap();
    assert_eq!(matrix.observed_passed_verified, 1);
    assert_eq!(matrix.simulated_passed_verified, 0);

    let runs = kernel.store.list_runs_for_task("TASK-REAL").unwrap();
    assert!(runs.iter().all(|r| r.usage.tokens == MetricValue::Unknown));

    for backend in [
        Box::new(DshProvider::new()) as Box<dyn Provider>,
        Box::new(CodexCliProvider::new()),
        Box::new(AntigravityProvider::new()),
    ] {
        let probe = backend.probe().await.unwrap();
        assert!(!probe.verified);
        assert!(backend.capabilities().side_effecting);
        assert_eq!(
            backend.capabilities().work_submit,
            CapabilityState::Unverified
        );
    }
}

#[tokio::test]
async fn m0_05_reject_claimed_success_when_artifact_missing_version_mismatch_or_undelivered() {
    let dir = TempDir::new().unwrap();
    let sim = Arc::new(TestDoubleProvider::new("test-double"));

    let registry = ProviderRegistry::new();
    registry.register(sim.clone());
    let kernel = RuntimeKernel::open_with_providers(dir.path(), registry).unwrap();

    let mut params = base_task_params("TASK-M05", TaskKind::OneShot, 50);
    params.delivery_requirements = vec![DeliveryRequirement {
        id: "DEL-1".into(),
        target_location: "release-bucket/v1".into(),
        required_artifact_kind: ArtifactKind::Report,
        required: true,
    }];
    kernel.create_task(params).unwrap();
    kernel
        .register_agent(
            Some("agt_m05".into()),
            "m05",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    let w_missing = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_MISSING".into()),
            task_id: "TASK-M05".into(),
            title: "Claims success with no artifact".into(),
            description: "Should be rejected".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "deliverable.txt".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();

    let w_ver = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_VER".into()),
            task_id: "TASK-M05".into(),
            title: "Version mismatch".into(),
            description: "Evidence tested 1.0.0, artifact is 2.0.0".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "kernel.bin".into(),
                kind: ArtifactKind::Binary,
                required_version: "2.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();

    let w_undeliv = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_UNDELIV".into()),
            task_id: "TASK-M05".into(),
            title: "Claimed delivery only".into(),
            description: "Has artifact & self-claimed delivery target without independent confirm"
                .into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "release.zip".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: Some("release-bucket/v1".into()),
            }],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();

    sim.set_work_behavior(
        &w_missing.id,
        WorkDoubleBehavior::ClaimSuccessWithoutArtifact,
    );
    sim.set_work_behavior(
        &w_ver.id,
        WorkDoubleBehavior::ClaimSuccessWithVersionMismatch {
            criterion_id: Some("C1".into()),
            produced_version: "2.0.0".into(),
            tested_version: "1.0.0".into(),
            artifact_name: "kernel.bin".into(),
        },
    );
    sim.set_work_behavior(
        &w_undeliv.id,
        WorkDoubleBehavior::Normal {
            delay_ms: 5,
            criterion_id: Some("C1".into()),
            artifact_name: "release.zip".into(),
            artifact_version: "1.0.0".into(),
            tested_version: "1.0.0".into(),
            claimed_delivery_target: Some("release-bucket/v1".into()),
            tokens: 50,
            cost_usd_micros: 50,
        },
    );

    let rep = kernel.scheduler.tick().await.unwrap();
    assert_eq!(rep.review_ready_work_items.len(), 3);

    // Even after provider claimed delivery_target, kernel keeps DispatchedPendingConfirm.
    let undeliv_wi = kernel.store.get_work_item(&w_undeliv.id).unwrap();
    assert_eq!(
        undeliv_wi.delivery_status,
        DeliveryStatus::DispatchedPendingConfirm
    );

    verify_and_accept_all_for_task(&kernel, "TASK-M05", Some("C1"));
    for wi in kernel.store.list_work_items_for_task("TASK-M05").unwrap() {
        assert_eq!(wi.status, WorkItemStatus::Rejected);
    }
    let runs = kernel.store.list_runs_for_task("TASK-M05").unwrap();
    assert_eq!(runs.len(), 3);
    assert!(runs.iter().all(|r| r.status == RunStatus::Succeeded));

    let err = kernel.complete_oneshot_task("TASK-M05").unwrap_err();
    assert!(matches!(err, RsiError::AcceptanceRejected(_)));
}

#[tokio::test]
async fn m0_06_midflight_revision_of_goal_harness_budget_and_eval_policy() {
    let dir = TempDir::new().unwrap();
    let kernel = RuntimeKernel::open(dir.path()).unwrap();
    kernel
        .create_task(base_task_params("TASK-REV", TaskKind::OneShot, 50))
        .unwrap();
    kernel
        .register_agent(
            Some("agt_rev".into()),
            "rev-worker",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W1".into()),
            task_id: "TASK-REV".into(),
            title: "Initial goal work".into(),
            description: "Optimize speed".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "deliverable.txt".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();

    kernel.scheduler.tick().await.unwrap();
    verify_and_accept_all_for_task(&kernel, "TASK-REV", Some("C1"));

    let old_evals = kernel.store.list_evaluations_for_task("TASK-REV").unwrap();
    let old_eval = &old_evals[0];
    assert_eq!(old_eval.verdict, EvaluationVerdict::Accepted);
    let old_goal_id = old_eval.goal_rev_id.clone();

    let (new_goal, impact_g) = kernel
        .revisions
        .revise_goal(
            "TASK-REV",
            &owner(),
            "Minimize VRAM while keeping speed regression <= 5%".into(),
            vec!["Observed evidence required".into()],
            vec![AcceptanceCriterion {
                id: "C-VRAM".into(),
                description: "Observed VRAM benchmark required".into(),
                min_evidence_origin: EvidenceOrigin::Observed,
                requires_verified: true,
                requires_independent_review: true,
                verification_kind: Default::default(),
            }],
            vec![],
            "priority shifted to VRAM".into(),
            RevisionDisposition::Replan,
            &kernel.budget,
        )
        .unwrap();
    assert_eq!(new_goal.version, 2);
    assert!(impact_g.invalidated_evaluations.contains(&old_eval.id));
    assert!(impact_g.remaining_budget.tokens_used > 0);

    let cur_h = kernel
        .store
        .get_harness_revision(
            &kernel
                .store
                .get_task("TASK-REV")
                .unwrap()
                .current_harness_rev_id,
        )
        .unwrap();
    let mut tightened_cap = cur_h.capabilities.clone();
    tightened_cap.allow_external_dispatch = false;
    let mut tightened_res = cur_h.resources.clone();
    tightened_res.max_tokens = Some(100);
    let mut new_eval_policy = cur_h.evaluation.clone();
    new_eval_policy.policy_rev_id = "epol_v2".into();

    let (new_harness, _) = kernel
        .revisions
        .revise_harness(
            "TASK-REV",
            &owner(),
            None,
            None,
            Some(tightened_cap),
            Some(tightened_res),
            None,
            Some(new_eval_policy),
            None,
            "tighten budget & revoke dispatch".into(),
            RevisionDisposition::Continue,
            &kernel.budget,
        )
        .unwrap();

    let runs = kernel.store.list_runs_for_task("TASK-REV").unwrap();
    assert_eq!(runs[0].goal_rev_id, old_goal_id);

    let comp_err = kernel.complete_oneshot_task("TASK-REV").unwrap_err();
    assert!(matches!(comp_err, RsiError::AcceptanceRejected(_)));

    let arts = kernel.store.list_artifacts_for_work_item(&wi.id).unwrap();
    let evs = kernel.store.list_evidences_for_work_item(&wi.id).unwrap();
    let reuse_eval = AcceptanceEngine::evaluate_cross_revision_reuse(
        &wi,
        &new_goal,
        &new_harness,
        &reviewer().id,
        old_eval,
        &arts,
        &evs,
        &kernel.blobs,
    );
    assert_eq!(reuse_eval.verdict, EvaluationVerdict::Rejected);
    assert_eq!(
        reuse_eval.reused_from_eval_id.as_deref(),
        Some(old_eval.id.as_str())
    );

    let op = kernel
        .ledger
        .prepare_operation(
            "TASK-REV",
            &new_goal.id,
            None,
            None,
            "deploy",
            "prod",
            "auth_1",
            &serde_json::json!({}),
            "scope",
            true,
            "test-double",
        )
        .unwrap();
    let owner_tok = kernel.current_owner_token().unwrap();
    let err = kernel
        .ledger
        .execute_operation(
            &op.id,
            kernel.providers.get("test-double").unwrap().as_ref(),
            serde_json::json!({}),
            &kernel.budget,
            &owner_tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, RsiError::PermissionDenied(_)));
}

#[tokio::test]
async fn m0_07_terminate_session_swap_agent_provider_and_restart() {
    let dir = TempDir::new().unwrap();
    let wi_id;
    {
        let kernel = RuntimeKernel::open(dir.path()).unwrap();
        let mut params = base_task_params("TASK-HANDOFF", TaskKind::LongRunning, 80);
        params.allowed_providers = vec!["test-double".into(), "alt-provider".into()];
        kernel.create_task(params).unwrap();

        kernel
            .register_agent(
                Some("agt_A".into()),
                "Agent A",
                "test-double",
                vec!["implementer".into()],
            )
            .unwrap();

        let ses_a = rsi_core::Session {
            id: "ses_A".into(),
            task_id: "TASK-HANDOFF".into(),
            agent_id: "agt_A".into(),
            provider_id: "test-double".into(),
            remote_session_id: Some("rem_A".into()),
            status: SessionStatus::Active,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        kernel.store.upsert_session(&ses_a, "Created").unwrap();

        let wi = kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("W1".into()),
                task_id: "TASK-HANDOFF".into(),
                title: "Step 1".into(),
                description: "Carry forward work".into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![ExpectedArtifactSpec {
                    name: "deliverable.txt".into(),
                    kind: ArtifactKind::Report,
                    required_version: "1.0.0".into(),
                    delivery_target: None,
                }],
                acceptance_criterion_ids: vec!["C1".into()],
                estimated_usage: None,
            })
            .unwrap();
        wi_id = wi.id;

        kernel
            .checkpoints
            .create_checkpoint(
                "TASK-HANDOFF",
                vec!["Use SQLite WAL for state".into()],
                vec!["Complete W1 under Agent B".into()],
                vec![],
                Some("Background note from Agent A".into()),
            )
            .unwrap();
    }

    let registry = ProviderRegistry::with_defaults();
    registry.register(Arc::new(TestDoubleProvider::new("alt-provider")));
    let reopened = RuntimeKernel::open_with_providers(dir.path(), registry).unwrap();
    assert!(reopened
        .last_recovery
        .marked_lost_sessions
        .contains(&"ses_A".to_string()));

    let mut agt_a = reopened.store.get_agent("agt_A").unwrap();
    agt_a.active = false;
    reopened.store.upsert_agent(&agt_a, "Deactivated").unwrap();

    reopened
        .register_agent(
            Some("agt_B".into()),
            "Agent B",
            "alt-provider",
            vec!["implementer".into()],
        )
        .unwrap();

    let handoff = reopened
        .checkpoints
        .build_handoff(
            "TASK-HANDOFF",
            "implementer",
            &reopened.budget,
            &reopened.knowledge,
        )
        .unwrap();
    assert_eq!(
        handoff.decisions,
        vec!["Use SQLite WAL for state".to_string()]
    );
    assert_eq!(handoff.work_items.len(), 1);
    assert_eq!(handoff.work_items[0].id, wi_id);

    let rep = reopened.scheduler.tick().await.unwrap();
    assert_eq!(rep.review_ready_work_items, vec![wi_id.clone()]);
    verify_and_accept_all_for_task(&reopened, "TASK-HANDOFF", Some("C1"));
    assert_eq!(
        reopened.store.get_work_item(&wi_id).unwrap().status,
        WorkItemStatus::Accepted
    );
    let runs = reopened.store.list_runs_for_task("TASK-HANDOFF").unwrap();
    assert_eq!(runs[0].agent_id, "agt_B");
    assert_eq!(runs[0].provider_id, "alt-provider");
}

#[tokio::test]
async fn m0_08_oneshot_lost_receipt_restart_and_replan_no_resend() {
    let dir = TempDir::new().unwrap();
    let sink = Arc::new(SharedRemoteSink::default());

    let (op_id, op_unqueryable_id, op_async_id);
    {
        let fault_p = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
        fault_p.set_fault_mode(FaultMode::DropReceiptAfterAccept { queryable: true });
        let alt_p = Arc::new(FaultInjectingProvider::new("alt-channel", sink.clone()));

        let reg = ProviderRegistry::new();
        reg.register(fault_p.clone());
        reg.register(alt_p);

        let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
        let owner_tok = kernel.current_owner_token().unwrap();
        let mut params = base_task_params("TASK-OP", TaskKind::OneShot, 50);
        params.allowed_providers = vec!["fault-p".into(), "alt-channel".into()];
        let task = kernel.create_task(params).unwrap();

        let payload1 = serde_json::json!({"job": "train"});
        let op = kernel
            .ledger
            .prepare_operation(
                "TASK-OP",
                &task.current_goal_rev_id,
                None,
                None,
                "remote_experiment",
                "cluster-gpu-1",
                "auth-exp-001",
                &payload1,
                "authorized-single-shot",
                true,
                "fault-p",
            )
            .unwrap();
        op_id = op.id.clone();

        let executed = kernel
            .ledger
            .execute_operation(
                &op.id,
                fault_p.as_ref(),
                payload1,
                &kernel.budget,
                &owner_tok,
                &owner(),
                DispatchCrashHook::None,
            )
            .await
            .unwrap();
        assert_eq!(executed.state, OperationState::Unknown);
        assert_eq!(sink.received_total(), 1);

        fault_p.set_fault_mode(FaultMode::DropReceiptAfterAccept { queryable: false });
        let payload2 = serde_json::json!({"msg": "hi"});
        let op2 = kernel
            .ledger
            .prepare_operation(
                "TASK-OP",
                &task.current_goal_rev_id,
                None,
                None,
                "external_send",
                "webhook-1",
                "auth-send-002",
                &payload2,
                "authorized-single-shot",
                true,
                "fault-p",
            )
            .unwrap();
        op_unqueryable_id = op2.id.clone();
        let executed2 = kernel
            .ledger
            .execute_operation(
                &op2.id,
                fault_p.as_ref(),
                payload2,
                &kernel.budget,
                &owner_tok,
                &owner(),
                DispatchCrashHook::None,
            )
            .await
            .unwrap();
        assert_eq!(executed2.state, OperationState::Unknown);
        assert_eq!(sink.received_total(), 2);

        fault_p.set_fault_mode(FaultMode::AcknowledgeAsync);
        let payload3 = serde_json::json!({"job": "async-bench"});
        let op_async = kernel
            .ledger
            .prepare_operation(
                "TASK-OP",
                &task.current_goal_rev_id,
                None,
                None,
                "remote_experiment",
                "cluster-gpu-3",
                "auth-async-003",
                &payload3,
                "authorized-single-shot",
                true,
                "fault-p",
            )
            .unwrap();
        op_async_id = op_async.id.clone();
        let executed3 = kernel
            .ledger
            .execute_operation(
                &op_async.id,
                fault_p.as_ref(),
                payload3,
                &kernel.budget,
                &owner_tok,
                &owner(),
                DispatchCrashHook::None,
            )
            .await
            .unwrap();
        assert_eq!(executed3.state, OperationState::Acknowledged);
        assert_eq!(sink.received_total(), 3);
    }

    let fault_p = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
    let alt_p = Arc::new(FaultInjectingProvider::new("alt-channel", sink.clone()));
    let reg = ProviderRegistry::new();
    reg.register(fault_p.clone());
    reg.register(alt_p.clone());

    let reopened = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    let owner_tok = reopened.current_owner_token().unwrap();
    assert!(reopened
        .last_recovery
        .unresolved_or_unknown_operations
        .contains(&op_id));

    let err1 = reopened
        .ledger
        .execute_operation(
            &op_id,
            fault_p.as_ref(),
            serde_json::json!({"job": "train"}),
            &reopened.budget,
            &owner_tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err1, RsiError::OneShotResendBlocked { .. }));

    let err2 = reopened
        .ledger
        .execute_operation(
            &op_id,
            alt_p.as_ref(),
            serde_json::json!({"job": "train"}),
            &reopened.budget,
            &owner_tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err2, RsiError::OneShotResendBlocked { .. }));

    // Replan with same authorization + intent (even with one_shot_strict=false!) -> STILL BLOCKED!
    let task = reopened.store.get_task("TASK-OP").unwrap();
    let dup_op = reopened
        .ledger
        .prepare_operation(
            "TASK-OP",
            &task.current_goal_rev_id,
            None,
            None,
            "remote_experiment",
            "cluster-gpu-1",
            "auth-exp-001",
            &serde_json::json!({"job": "train"}),
            "authorized-single-shot",
            false,
            "alt-channel",
        )
        .unwrap();
    let err3 = reopened
        .ledger
        .execute_operation(
            &dup_op.id,
            alt_p.as_ref(),
            serde_json::json!({"job": "train"}),
            &reopened.budget,
            &owner_tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err3, RsiError::OneShotResendBlocked { .. }));

    let reconciled_1 = reopened
        .ledger
        .reconcile_operation_readonly(&op_id, fault_p.as_ref())
        .await
        .unwrap();
    assert_eq!(reconciled_1.state, OperationState::Confirmed);

    let reconciled_2 = reopened
        .ledger
        .reconcile_operation_readonly(&op_unqueryable_id, fault_p.as_ref())
        .await
        .unwrap();
    assert_eq!(reconciled_2.state, OperationState::Unresolved);

    let reconciled_async = reopened
        .ledger
        .reconcile_operation_readonly(&op_async_id, fault_p.as_ref())
        .await
        .unwrap();
    assert_eq!(reconciled_async.state, OperationState::Confirmed);

    assert_eq!(sink.received_total(), 3);
}

#[tokio::test]
async fn m0_09_crash_after_dispatch_intent_vs_prepared_queue() {
    let dir = TempDir::new().unwrap();
    let sink = Arc::new(SharedRemoteSink::default());
    let (op_crashed_id, op_queued_id);

    {
        let fault_p = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
        let reg = ProviderRegistry::new();
        reg.register(fault_p.clone());
        let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
        let owner_tok = kernel.current_owner_token().unwrap();
        let mut params = base_task_params("TASK-CRASH", TaskKind::OneShot, 50);
        params.allowed_providers = vec!["fault-p".into()];
        let task = kernel.create_task(params).unwrap();

        let op_crashed = kernel
            .ledger
            .prepare_operation(
                "TASK-CRASH",
                &task.current_goal_rev_id,
                None,
                None,
                "deploy",
                "target-a",
                "auth-crashed",
                &serde_json::json!({}),
                "scope",
                true,
                "fault-p",
            )
            .unwrap();
        op_crashed_id = op_crashed.id.clone();

        let op_queued = kernel
            .ledger
            .prepare_operation(
                "TASK-CRASH",
                &task.current_goal_rev_id,
                None,
                None,
                "deploy",
                "target-b",
                "auth-queued",
                &serde_json::json!({}),
                "scope",
                true,
                "fault-p",
            )
            .unwrap();
        op_queued_id = op_queued.id.clone();

        let crash_err = kernel
            .ledger
            .execute_operation(
                &op_crashed_id,
                fault_p.as_ref(),
                serde_json::json!({}),
                &kernel.budget,
                &owner_tok,
                &owner(),
                DispatchCrashHook::CrashAfterIntentBeforeRemoteCall,
            )
            .await
            .unwrap_err();
        assert!(matches!(crash_err, RsiError::StorageError(_)));
        assert_eq!(sink.received_total(), 0);
    }

    let fault_p = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
    let reg = ProviderRegistry::new();
    reg.register(fault_p.clone());
    let reopened = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    let owner_tok = reopened.current_owner_token().unwrap();

    assert!(reopened
        .last_recovery
        .recovered_dispatching_to_unknown
        .contains(&op_crashed_id));
    assert!(reopened
        .last_recovery
        .prepared_operations_pending
        .contains(&op_queued_id));

    let op_crashed_after = reopened.store.get_operation(&op_crashed_id).unwrap();
    assert_eq!(op_crashed_after.state, OperationState::Unknown);

    let resend_err = reopened
        .ledger
        .execute_operation(
            &op_crashed_id,
            fault_p.as_ref(),
            serde_json::json!({}),
            &reopened.budget,
            &owner_tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap_err();
    assert!(matches!(resend_err, RsiError::OneShotResendBlocked { .. }));

    let op_queued_res = reopened
        .ledger
        .execute_operation(
            &op_queued_id,
            fault_p.as_ref(),
            serde_json::json!({}),
            &reopened.budget,
            &owner_tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap();
    assert_eq!(op_queued_res.state, OperationState::Confirmed);
    assert_eq!(sink.received_total(), 1);
}

#[tokio::test]
async fn m0_10_scoped_knowledge_isolation_and_authorized_sharing() {
    let dir = TempDir::new().unwrap();
    let kernel = RuntimeKernel::open(dir.path()).unwrap();

    let mut p_a = base_task_params("TASK-A", TaskKind::LongRunning, 50);
    p_a.allow_cross_task_read = true;
    p_a.allow_export = true;
    kernel.create_task(p_a).unwrap();

    let mut p_b = base_task_params("TASK-B", TaskKind::OneShot, 50);
    p_b.allow_cross_task_read = true;
    p_b.allow_export = true;
    kernel.create_task(p_b).unwrap();

    let k_priv_a = kernel
        .knowledge
        .add_entry(
            "Private A Finding",
            KnowledgeCategory::Fact,
            "token_count: 42; API_KEY=sk-secret999999999",
            "TASK-A",
            "agt_1",
            vec![],
            "TASK-A only",
            VerificationStatus::Verified,
            9_000,
            AccessScope::TaskPrivate("TASK-A".into()),
        )
        .unwrap();

    let k_shared = kernel
        .knowledge
        .add_entry(
            "Shared Method",
            KnowledgeCategory::Method,
            "Shared profiling technique",
            "TASK-A",
            "agt_1",
            vec![],
            "A and B",
            VerificationStatus::Verified,
            8_500,
            AccessScope::AuthorizedShared(vec!["TASK-A".into(), "TASK-B".into()]),
        )
        .unwrap();

    let k_pub = kernel
        .knowledge
        .add_entry(
            "Public Guide",
            KnowledgeCategory::Method,
            "General safe method",
            "TASK-A",
            "agt_1",
            vec![],
            "All",
            VerificationStatus::Verified,
            9_500,
            AccessScope::Public,
        )
        .unwrap();

    let derived = kernel
        .knowledge
        .derive_entry(
            &[k_priv_a.id.clone(), k_pub.id.clone()],
            "Derived Summary",
            KnowledgeCategory::Experience,
            "Summary combining private and public",
            "TASK-A",
            "agt_1",
            "derived",
        )
        .unwrap();
    assert_eq!(
        derived.access_scope,
        AccessScope::TaskPrivate("TASK-A".into())
    );

    let b_results = kernel
        .knowledge
        .search_for_task("TASK-B", None, None)
        .unwrap();
    let b_ids: Vec<&str> = b_results.iter().map(|e| e.id.as_str()).collect();
    assert!(b_ids.contains(&k_shared.id.as_str()));
    assert!(b_ids.contains(&k_pub.id.as_str()));
    assert!(!b_ids.contains(&k_priv_a.id.as_str()));
    assert!(!b_ids.contains(&derived.id.as_str()));

    let handoff_b = kernel
        .checkpoints
        .build_handoff("TASK-B", "implementer", &kernel.budget, &kernel.knowledge)
        .unwrap();
    assert!(handoff_b
        .authorized_knowledge
        .iter()
        .all(|e| e.id != k_priv_a.id && e.id != derived.id));

    let a_results = kernel
        .knowledge
        .search_for_task("TASK-A", None, None)
        .unwrap();
    let a_priv = a_results.iter().find(|e| e.id == k_priv_a.id).unwrap();
    assert!(a_priv.content.contains("token_count: 42"));
    assert!(!a_priv.content.contains("sk-secret999999999"));
    assert!(a_priv.content.contains("[REDACTED]"));

    let pub_export = kernel
        .knowledge
        .export_safe_entries("TASK-A", true)
        .unwrap();
    assert_eq!(pub_export.len(), 1);
    assert_eq!(pub_export[0].id, k_pub.id);
}

#[tokio::test]
async fn m0_11_separate_reporting_of_simulated_passed_observed_not_run_and_observed_failed() {
    let dir = TempDir::new().unwrap();
    let kernel = RuntimeKernel::open(dir.path()).unwrap();
    let task = kernel
        .create_task(base_task_params("TASK-MAT", TaskKind::OneShot, 50))
        .unwrap();

    let env = EnvironmentSnapshot {
        os: std::env::consts::OS.into(),
        runtime_release_id: "V0.0.0".into(),
        provider_id: "mixed".into(),
        provider_version: None,
        model_version: None,
        workspace_ref: None,
        extra: BTreeMap::new(),
    };

    for (origin, outcome, verification, summary) in [
        (
            EvidenceOrigin::Simulated,
            ExecutionOutcome::Passed,
            VerificationStatus::Verified,
            "sim pass",
        ),
        (
            EvidenceOrigin::Observed,
            ExecutionOutcome::NotRun,
            VerificationStatus::Unverified,
            "real device not run",
        ),
        (
            EvidenceOrigin::Observed,
            ExecutionOutcome::Failed,
            VerificationStatus::Verified,
            "real device failed",
        ),
    ] {
        kernel
            .store
            .insert_evidence(&Evidence {
                id: new_evidence_id(),
                task_id: "TASK-MAT".into(),
                work_item_id: "wi_1".into(),
                goal_rev_id: task.current_goal_rev_id.clone(),
                criterion_id: Some("C1".into()),
                run_id: Some(new_run_id()),
                artifact_id: None,
                tested_artifact_version: None,
                origin,
                outcome,
                verification,
                summary: summary.into(),
                input_digest: "d".into(),
                environment: env.clone(),
                blob_rel_path: None,
                sha256: None,
                receipt_ref: None,
                created_at: Utc::now(),
            })
            .unwrap();
    }

    let matrix = kernel.evidence_matrix("TASK-MAT").unwrap();
    assert_eq!(matrix.simulated_passed_verified, 1);
    assert_eq!(matrix.observed_passed_verified, 0);
    assert_eq!(matrix.observed_not_run, 1);
    assert_eq!(matrix.observed_failed, 1);
    assert_eq!(matrix.rows.len(), 3);
}

#[tokio::test]
async fn m0_12_task000_candidate_comparison_controlled_switch_and_rollback_preserving_ledger() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let dir = TempDir::new().unwrap();
    let sink = Arc::new(SharedRemoteSink::default());
    let fault_p = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
    let sim = Arc::new(TestDoubleProvider::new("test-double"));

    let reg = ProviderRegistry::new();
    reg.register(fault_p.clone());
    reg.register(sim);

    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    let mut params = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    params.allowed_providers = vec!["test-double".into(), "fault-p".into()];
    let task_000 = kernel.create_task(params).unwrap();
    kernel
        .register_agent(
            Some("agt_000".into()),
            "v0-worker",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_BENCH".into()),
            task_id: "TASK-000".into(),
            title: "Verify V1 candidate".into(),
            description: "Run candidate comparison".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "deliverable.txt".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();

    kernel.scheduler.tick().await.unwrap();
    verify_and_accept_all_for_task(&kernel, "TASK-000", Some("C1"));
    let evs = kernel.store.list_evidences_for_work_item(&wi.id).unwrap();
    let wi_eval = kernel.store.list_evaluations_for_task("TASK-000").unwrap()[0].clone();

    let prop_bad = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "scheduler",
            "Skip pending-item check",
            "Faster",
            "Low",
            "Eval",
            "Switch",
            "Rollback",
        )
        .unwrap();
    let rel_bad = kernel
        .upgrade
        .register_candidate_release(
            &prop_bad.id,
            "V1.0.0-bad",
            Some(rsi_bin.display().to_string()),
            Some(wi_eval.id.clone()),
        )
        .unwrap();
    let rejected = kernel
        .upgrade
        .reject_candidate(&rel_bad.id, "Dropped open todos during handoff")
        .unwrap();
    assert_eq!(rejected.state, ReleaseState::Rejected);
    assert_eq!(
        kernel
            .store
            .get_change_proposal(&prop_bad.id)
            .unwrap()
            .status,
        ProposalStatus::Rejected
    );

    let worktree_dir = TempDir::new().unwrap();
    let (pass_prog, pass_args): (PathBuf, Vec<String>) = if cfg!(windows) {
        (
            PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            vec![
                "/C".into(),
                "echo test m0_12_smoke ... ok & echo test result: ok. 1 passed; 0 failed;".into(),
            ],
        )
    } else {
        (
            PathBuf::from("/bin/sh"),
            vec![
                "-c".into(),
                "echo 'test m0_12_smoke ... ok'; echo 'test result: ok. 1 passed; 0 failed;'"
                    .into(),
            ],
        )
    };
    let mut base_spec = CandidateEvalSpec::for_worktree(worktree_dir.path());
    base_spec.binary_override = Some(rsi_bin.clone());
    base_spec.bench_samples = 3;
    base_spec.test_cmd = Some((pass_prog.clone(), pass_args.clone()));
    kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &base_spec, &kernel.blobs)
        .unwrap();

    let prop_v1 = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "handoff",
            "Structured checkpoints reduce recovery overhead",
            "Lower recovery latency",
            "1 iteration",
            "Shadow + comparison eval",
            "Controlled switch",
            "Rollback to V0.0.0",
        )
        .unwrap();
    let rel_v1 = kernel
        .upgrade
        .register_candidate_release(
            &prop_v1.id,
            "V1.0.0",
            Some(rsi_bin.display().to_string()),
            None,
        )
        .unwrap();

    let mut cand_spec = CandidateEvalSpec::for_worktree(worktree_dir.path());
    cand_spec.binary_override = Some(rsi_bin.clone());
    cand_spec.bench_samples = 3;
    cand_spec.test_cmd = Some((pass_prog, pass_args));
    let eval_rep = kernel
        .upgrade
        .evaluate_candidate_worktree(
            &rel_v1.id,
            "TASK-000",
            &wi.id,
            &cand_spec,
            None,
            &kernel.blobs,
        )
        .unwrap();
    assert_eq!(eval_rep.evaluation.verdict, EvaluationVerdict::Accepted);
    assert!(eval_rep.regressions.is_empty());
    let _ = evs;

    let bad_guard = kernel
        .upgrade
        .shadow_verify_candidate(
            &rel_v1.id,
            ShadowGuard {
                allow_external_dispatch: true,
            },
        )
        .await;
    assert!(matches!(bad_guard, Err(RsiError::PermissionDenied(_))));

    let shadow_rep = kernel
        .upgrade
        .shadow_verify_candidate(&rel_v1.id, ShadowGuard::default())
        .await
        .unwrap();
    assert!(shadow_rep.external_dispatch_blocked);
    assert!(shadow_rep.env_cleared);
    assert!(shadow_rep.network_proxy_blackholed);
    assert!(shadow_rep.temp_dir_isolated);
    assert!(shadow_rep.recovery_ok);
    assert!(!shadow_rep.binary_sha256.is_empty());

    let stale_owner_tok = kernel.current_owner_token().unwrap();
    let active_v1 = kernel
        .upgrade
        .controlled_switch(&rel_v1.id, &owner(), "V1 passed comparison eval")
        .unwrap();
    assert_eq!(active_v1.state, ReleaseState::Active);
    let new_owner_tok = kernel.current_owner_token().unwrap();
    assert_ne!(stale_owner_tok, new_owner_tok);

    // Reopen runtime after switch: active release MUST remain rel_v1 (never fall back to V0.0.0!).
    drop(kernel);
    let reg_reopen = ProviderRegistry::new();
    reg_reopen.register(fault_p.clone());
    reg_reopen.register(Arc::new(TestDoubleProvider::new("test-double")));
    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg_reopen).unwrap();
    assert_eq!(kernel.upgrade.active_release().unwrap().id, rel_v1.id);
    assert_eq!(kernel.current_owner_token().unwrap(), new_owner_tok);

    fault_p.set_fault_mode(FaultMode::DropReceiptAfterAccept { queryable: true });
    let payload_canary = serde_json::json!({"canary": 1});
    let op_v1 = kernel
        .ledger
        .prepare_operation(
            "TASK-000",
            &task_000.current_goal_rev_id,
            None,
            None,
            "deploy",
            "canary",
            "v1-canary-op",
            &payload_canary,
            "authorized",
            true,
            "fault-p",
        )
        .unwrap();

    // Stale V0 owner token MUST be rejected by fencing!
    let stale_err = kernel
        .ledger
        .execute_operation(
            &op_v1.id,
            fault_p.as_ref(),
            payload_canary.clone(),
            &kernel.budget,
            &stale_owner_tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, RsiError::FencingTokenMismatch { .. }));
    assert_eq!(sink.received_total(), 0);

    let op_after = kernel
        .ledger
        .execute_operation(
            &op_v1.id,
            fault_p.as_ref(),
            payload_canary.clone(),
            &kernel.budget,
            &new_owner_tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap();
    assert_eq!(op_after.state, OperationState::Unknown);
    assert_eq!(sink.received_total(), 1);

    let rb = kernel
        .upgrade
        .rollback_to_release("V0.0.0", &owner(), "canary regression")
        .unwrap();
    assert_eq!(rb.restored_release_id, "V0.0.0");
    assert!(rb.preserved_operations_after_snapshot >= 1);
    assert_eq!(kernel.upgrade.active_release().unwrap().id, "V0.0.0");

    let cur_tok = kernel.current_owner_token().unwrap();
    let resend_err = kernel
        .ledger
        .execute_operation(
            &op_v1.id,
            fault_p.as_ref(),
            payload_canary,
            &kernel.budget,
            &cur_tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap_err();
    assert!(matches!(resend_err, RsiError::OneShotResendBlocked { .. }));
    assert_eq!(sink.received_total(), 1);
}

#[test]
fn m0_13_public_repo_independence_and_hygiene() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();

    let forbidden_needles = [
        concat!("LLMRSIHarness", "-private"),
        concat!("LLMRSIHarness", "-knowledge"),
    ];
    let forbidden_dirs = [
        ".rsi-data",
        ".rsi-runtime-data",
        "blobs",
        "restricted_receipts",
        "docs",
    ];

    fn has_secret_token_literal(text: &str) -> bool {
        for prefix in [concat!("ghp", "_"), concat!("sk-live", "-")] {
            let mut rest = text;
            while let Some(idx) = rest.find(prefix) {
                let after = &rest[idx + prefix.len()..];
                let alnum_len = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .count();
                if alnum_len >= 16 {
                    return true;
                }
                rest = after;
            }
        }
        false
    }

    fn scan_all(dir: &std::path::Path, forbidden: &[&str], forbidden_dirs: &[&str]) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | ".git") {
                continue;
            }
            assert!(
                !forbidden_dirs.contains(&name),
                "unexpected runtime/docs directory inside public repo: {}",
                path.display()
            );
            assert!(
                !name.ends_with(".db") && !name.ends_with(".db-wal") && name != ".runtime.lock",
                "unexpected runtime database/lock file inside public repo: {}",
                path.display()
            );
            if path.is_dir() {
                scan_all(&path, forbidden, forbidden_dirs);
            } else if matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("rs" | "toml" | "md")
            ) {
                let text = std::fs::read_to_string(&path).unwrap();
                for needle in forbidden {
                    assert!(
                        !text.contains(needle),
                        "public repo file {} contains forbidden reference '{}'",
                        path.display(),
                        needle
                    );
                }
                assert!(
                    !has_secret_token_literal(&text),
                    "public repo file {} contains potential secret token literal",
                    path.display()
                );
            }
        }
    }

    scan_all(repo_root, &forbidden_needles, &forbidden_dirs);
    assert!(repo_root
        .join("examples")
        .join("task000_bootstrap.toml")
        .exists());
    assert!(repo_root.join("README.md").exists());
}

#[tokio::test]
async fn p0_01_scheduler_crash_after_accept_never_resubmits_and_payload_digest_checked() {
    let dir = TempDir::new().unwrap();
    let sink = Arc::new(SharedRemoteSink::default());
    let wi_id;
    {
        let fault_p = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
        fault_p.set_fault_mode(FaultMode::TransportErrorAfterSubmitWork);
        let reg = ProviderRegistry::new();
        reg.register(fault_p);

        let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
        let mut params = base_task_params("TASK-P01", TaskKind::OneShot, 50);
        params.allowed_providers = vec!["fault-p".into()];
        kernel.create_task(params).unwrap();
        kernel
            .register_agent(
                Some("agt_p01".into()),
                "p01",
                "fault-p",
                vec!["implementer".into()],
            )
            .unwrap();
        let wi = kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("W1".into()),
                task_id: "TASK-P01".into(),
                title: "Side-effecting submit".into(),
                description: "Submit work".into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .unwrap();
        wi_id = wi.id;

        kernel.scheduler.tick().await.unwrap();
        assert_eq!(sink.received_total(), 1);
        assert_eq!(
            kernel.store.get_work_item(&wi_id).unwrap().status,
            WorkItemStatus::Blocked
        );
    }

    // Restart, try scheduling again -> MUST NOT resubmit!
    let fault_p = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
    let reg = ProviderRegistry::new();
    reg.register(fault_p.clone());
    let reopened = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    let rep = reopened.scheduler.tick().await.unwrap();
    assert!(rep.executed_run_ids.is_empty());
    assert_eq!(sink.received_total(), 1);

    // Also test payload digest tamper check on Prepared operation.
    let task = reopened.store.get_task("TASK-P01").unwrap();
    let op = reopened
        .ledger
        .prepare_operation(
            "TASK-P01",
            &task.current_goal_rev_id,
            None,
            None,
            "deploy",
            "t",
            "auth_digest",
            &serde_json::json!({"v": 1}),
            "s",
            true,
            "fault-p",
        )
        .unwrap();
    let tok = reopened.current_owner_token().unwrap();
    let err = reopened
        .ledger
        .execute_operation(
            &op.id,
            fault_p.as_ref(),
            serde_json::json!({"v": 2}),
            &reopened.budget,
            &tok,
            &owner(),
            DispatchCrashHook::None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, RsiError::IntegrityViolation(_)));
    assert_eq!(sink.received_total(), 1);
}

#[tokio::test]
async fn p0_02_cross_task_same_local_id_strictly_isolated_and_duplicate_rejected() {
    let dir = TempDir::new().unwrap();
    let kernel = RuntimeKernel::open(dir.path()).unwrap();
    kernel
        .create_task(base_task_params("TASK-A", TaskKind::OneShot, 50))
        .unwrap();
    kernel
        .create_task(base_task_params("TASK-B", TaskKind::OneShot, 50))
        .unwrap();
    kernel
        .register_agent(
            Some("agt_iso".into()),
            "iso",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    for tid in ["TASK-A", "TASK-B"] {
        kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("W1".into()),
                task_id: tid.into(),
                title: format!("{tid}-W1"),
                description: "first".into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![ExpectedArtifactSpec {
                    name: "deliverable.txt".into(),
                    kind: ArtifactKind::Report,
                    required_version: "1.0.0".into(),
                    delivery_target: None,
                }],
                acceptance_criterion_ids: vec!["C1".into()],
                estimated_usage: None,
            })
            .unwrap();
        kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some("W2".into()),
                task_id: tid.into(),
                title: format!("{tid}-W2"),
                description: "second".into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec!["W1".into()],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: None,
            })
            .unwrap();
    }

    // Duplicate W1 inside TASK-A MUST be rejected, not overwrite!
    let dup = kernel.add_work_item(AddWorkItemParams {
        local_id: Some("W1".into()),
        task_id: "TASK-A".into(),
        title: "dup".into(),
        description: "dup".into(),
        role_id: "implementer".into(),
        assigned_agent_id: None,
        dependencies: vec![],
        resource_requests: vec![],
        expected_artifacts: vec![],
        acceptance_criterion_ids: vec![],
        estimated_usage: None,
    });
    assert!(matches!(dup, Err(RsiError::InvalidInput(_))));

    // Accept only TASK-A/W1; TASK-B/W2 MUST remain Planned.
    let mut task_b = kernel.store.get_task("TASK-B").unwrap();
    task_b.status = TaskStatus::Paused;
    kernel.store.upsert_task(&task_b, "Paused").unwrap();

    kernel.scheduler.tick().await.unwrap();
    verify_and_accept_all_for_task(&kernel, "TASK-A", Some("C1"));

    assert_eq!(
        kernel
            .store
            .get_work_item_by_local_id("TASK-A", "W2")
            .unwrap()
            .status,
        WorkItemStatus::Ready
    );
    assert_eq!(
        kernel
            .store
            .get_work_item_by_local_id("TASK-B", "W2")
            .unwrap()
            .status,
        WorkItemStatus::Planned
    );
    assert!(kernel
        .last_recovery
        .integrity
        .ownership_mismatches
        .is_empty());
}

#[tokio::test]
async fn p0_03_shadow_verification_leaves_production_state_identical_and_zero_external_calls() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let dir = TempDir::new().unwrap();
    let sink = Arc::new(SharedRemoteSink::default());
    let fault_p = Arc::new(FaultInjectingProvider::new("fault-p", sink.clone()));
    let reg = ProviderRegistry::new();
    reg.register(fault_p);

    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    let mut params = base_task_params("TASK-000", TaskKind::LongRunning, 100);
    params.allowed_providers = vec!["fault-p".into()];
    let t0 = kernel.create_task(params).unwrap();

    // Create an active session, running run, InProgress work item, and active lease in production DB.
    let ses = rsi_core::Session {
        id: "ses_live".into(),
        task_id: "TASK-000".into(),
        agent_id: "agt_live".into(),
        provider_id: "fault-p".into(),
        remote_session_id: Some("rem_live".into()),
        status: SessionStatus::Active,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    kernel.store.upsert_session(&ses, "Created").unwrap();

    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_LIVE".into()),
            task_id: "TASK-000".into(),
            title: "Live work".into(),
            description: "Running".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_live".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let mut wi_in_prog = wi.clone();
    wi_in_prog.status = WorkItemStatus::InProgress;
    wi_in_prog.version += 1;
    kernel
        .store
        .upsert_work_item(&wi_in_prog, "Started")
        .unwrap();

    let run = rsi_core::Run {
        id: "run_live".into(),
        task_id: "TASK-000".into(),
        work_item_id: wi.id.clone(),
        goal_rev_id: t0.current_goal_rev_id.clone(),
        harness_rev_id: t0.current_harness_rev_id.clone(),
        eval_policy_rev_id: "epol_v1".into(),
        agent_id: "agt_live".into(),
        session_id: ses.id.clone(),
        provider_id: "fault-p".into(),
        status: RunStatus::Running,
        input_digest: "d".into(),
        environment: EnvironmentSnapshot {
            os: "windows".into(),
            runtime_release_id: "V0.0.0".into(),
            provider_id: "fault-p".into(),
            provider_version: None,
            model_version: None,
            workspace_ref: None,
            extra: BTreeMap::new(),
        },
        usage: ResourceUsage::default(),
        claimed_outcome: None,
        remote_run_id: None,
        started_at: Utc::now(),
        finished_at: None,
        cancel_requested_at: None,
        cancel_confirmed_at: None,
    };
    kernel.store.upsert_run(&run, "Started").unwrap();

    let prop = kernel
        .upgrade
        .propose_change(
            "TASK-000",
            ImprovementLevel::L4Kernel,
            "shadow",
            "Verify isolated shadow",
            "Safe",
            "Low",
            "Shadow",
            "Switch",
            "Rollback",
        )
        .unwrap();
    let rel = kernel
        .upgrade
        .register_candidate_release(
            &prop.id,
            "V1.0.0",
            Some(rsi_bin.display().to_string()),
            None,
        )
        .unwrap();

    // Run shadow verification on isolated copy via candidate binary.
    let rep = kernel
        .upgrade
        .shadow_verify_candidate(&rel.id, ShadowGuard::default())
        .await
        .unwrap();
    assert!(rep.recovery_ok);
    assert!(rep
        .recovery_report
        .marked_lost_sessions
        .contains(&"ses_live".to_string()));
    assert_eq!(sink.received_total(), 0);

    // Production DB state MUST be untouched!
    assert_eq!(
        kernel
            .store
            .list_sessions()
            .unwrap()
            .into_iter()
            .find(|s| s.id == "ses_live")
            .unwrap()
            .status,
        SessionStatus::Active
    );
    assert_eq!(
        kernel.store.get_run("run_live").unwrap().status,
        RunStatus::Running
    );
    assert_eq!(
        kernel.store.get_work_item(&wi.id).unwrap().status,
        WorkItemStatus::InProgress
    );
}

#[tokio::test]
async fn p1_01_and_p1_02_strict_acceptance_and_per_delivery_verification() {
    let dir = TempDir::new().unwrap();
    let delivery_dir = TempDir::new().unwrap();
    let sim = Arc::new(TestDoubleProvider::new("test-double"));
    let reg = ProviderRegistry::new();
    reg.register(sim);

    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    let mut params = base_task_params("TASK-DEL", TaskKind::OneShot, 50);
    params.acceptance_criteria = vec![
        AcceptanceCriterion {
            id: "C1".into(),
            description: "First criterion".into(),
            min_evidence_origin: EvidenceOrigin::Simulated,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: Default::default(),
        },
        AcceptanceCriterion {
            id: "C2".into(),
            description: "Second criterion".into(),
            min_evidence_origin: EvidenceOrigin::Simulated,
            requires_verified: true,
            requires_independent_review: true,
            verification_kind: Default::default(),
        },
    ];
    let target_a = delivery_dir.path().join("out_a.txt");
    let target_b = delivery_dir.path().join("out_b.txt");
    params.delivery_requirements = vec![
        DeliveryRequirement {
            id: "D1".into(),
            target_location: target_a.display().to_string(),
            required_artifact_kind: ArtifactKind::Report,
            required: true,
        },
        DeliveryRequirement {
            id: "D2".into(),
            target_location: target_b.display().to_string(),
            required_artifact_kind: ArtifactKind::Report,
            required: true,
        },
    ];
    let task = kernel.create_task(params).unwrap();
    kernel
        .register_agent(
            Some("agt_del".into()),
            "agt-del",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    // Task with NO criteria and NO expected artifacts -> Inconclusive (never Accepted!).
    let mut empty_params = base_task_params("TASK-EMPTY-BASIS", TaskKind::OneShot, 10);
    empty_params.acceptance_criteria = vec![];
    kernel.create_task(empty_params).unwrap();
    let wi_empty = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_EMPTY".into()),
            task_id: "TASK-EMPTY-BASIS".into(),
            title: "Empty basis".into(),
            description: "No criteria".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();
    let (_, empty_eval) = kernel
        .evaluate_work_item(&wi_empty.id, &reviewer())
        .unwrap();
    assert_eq!(empty_eval.verdict, EvaluationVerdict::Inconclusive);

    // Work item covering C1 & C2 and both delivery targets.
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_MAIN".into()),
            task_id: "TASK-DEL".into(),
            title: "Main".into(),
            description: "Deliver A & B".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_del".into()),
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "deliverable.txt".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: Some(target_a.display().to_string()),
            }],
            acceptance_criterion_ids: vec!["C1".into(), "C2".into()],
            estimated_usage: None,
        })
        .unwrap();

    kernel.scheduler.tick().await.unwrap();
    let arts = kernel.store.list_artifacts_for_work_item(&wi.id).unwrap();
    let art = &arts[0];
    let art_bytes = kernel
        .blobs
        .read_and_verify(&art.blob_rel_path, &art.sha256)
        .unwrap();

    // Only C1 has evidence (via TestDouble) while C2 is missing -> Rejected!
    let evs = kernel.store.list_evidences_for_work_item(&wi.id).unwrap();
    let verifier = KernelArtifactChecksumVerifier;
    // Self-review MUST be rejected!
    let self_rev = kernel.verify_evidence(
        &evs[0].id,
        Some("C1"),
        &Principal::agent("agt_del", None),
        &verifier,
    );
    assert!(matches!(self_rev, Err(RsiError::PermissionDenied(_))));

    kernel
        .verify_evidence(&evs[0].id, Some("C1"), &reviewer(), &verifier)
        .unwrap();

    // Missing C2 & unconfirmed delivery -> Rejected.
    let (_, eval_partial) = kernel.evaluate_work_item(&wi.id, &reviewer()).unwrap();
    assert_eq!(eval_partial.verdict, EvaluationVerdict::Rejected);

    // Add C2 evidence, THEN add a newer FAILED evidence on C1 (v1 passed, v2 failed -> MUST reject!).
    let ev_c2 = Evidence {
        id: new_evidence_id(),
        task_id: "TASK-DEL".into(),
        work_item_id: wi.id.clone(),
        goal_rev_id: task.current_goal_rev_id.clone(),
        criterion_id: Some("C2".into()),
        run_id: Some(new_run_id()),
        artifact_id: Some(art.id.clone()),
        tested_artifact_version: Some("1.0.0".into()),
        origin: EvidenceOrigin::Simulated,
        outcome: ExecutionOutcome::Passed,
        verification: VerificationStatus::Verified,
        summary: "C2 pass".into(),
        input_digest: "d".into(),
        environment: evs[0].environment.clone(),
        blob_rel_path: None,
        sha256: None,
        receipt_ref: None,
        created_at: Utc::now(),
    };
    kernel.store.insert_evidence(&ev_c2).unwrap();

    // Real filesystem delivery check for target_a, while target_b is NOT delivered yet.
    std::fs::write(&target_a, &art_bytes).unwrap();
    let fs_verifier = FilesystemDeliveryVerifier;
    kernel
        .verify_delivery(
            &wi.id,
            &target_a.display().to_string(),
            "1.0.0",
            &art.sha256,
            &reviewer(),
            &fs_verifier,
        )
        .unwrap();

    let (_, eval_ok) = kernel.evaluate_work_item(&wi.id, &reviewer()).unwrap();
    assert_eq!(eval_ok.verdict, EvaluationVerdict::Accepted);

    // Task completion MUST still fail because D2 (target_b) is not confirmed and wi_empty isn't Accepted!
    let comp_err = kernel.complete_oneshot_task("TASK-DEL").unwrap_err();
    assert!(matches!(
        comp_err,
        RsiError::DeliveryNotConfirmed(_) | RsiError::AcceptanceRejected(_)
    ));

    // Also test v1-passed / v2-failed: inserting a newer Failed evidence for C1 causes re-evaluation to Reject!
    let ev_c1_fail = Evidence {
        id: new_evidence_id(),
        task_id: "TASK-DEL".into(),
        work_item_id: wi.id.clone(),
        goal_rev_id: task.current_goal_rev_id.clone(),
        criterion_id: Some("C1".into()),
        run_id: Some(new_run_id()),
        artifact_id: Some(art.id.clone()),
        tested_artifact_version: Some("1.0.0".into()),
        origin: EvidenceOrigin::Simulated,
        outcome: ExecutionOutcome::Failed,
        verification: VerificationStatus::Verified,
        summary: "C1 regressed".into(),
        input_digest: "d".into(),
        environment: evs[0].environment.clone(),
        blob_rel_path: None,
        sha256: None,
        receipt_ref: None,
        created_at: Utc::now() + chrono::Duration::milliseconds(50),
    };
    kernel.store.insert_evidence(&ev_c1_fail).unwrap();
    let (_, eval_regressed) = kernel.evaluate_work_item(&wi.id, &reviewer()).unwrap();
    assert_eq!(eval_regressed.verdict, EvaluationVerdict::Rejected);
}

#[tokio::test]
async fn p1_03_inflight_stale_run_cannot_overwrite_new_goal_pause_or_cancel() {
    let dir = TempDir::new().unwrap();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let sim = Arc::new(TestDoubleProvider::new("test-double"));
    let reg = ProviderRegistry::new();
    reg.register(sim.clone());

    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    kernel
        .create_task(base_task_params("TASK-RACE", TaskKind::OneShot, 50))
        .unwrap();
    kernel
        .register_agent(
            Some("agt_race".into()),
            "race",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_RACE".into()),
            task_id: "TASK-RACE".into(),
            title: "In-flight race".into(),
            description: "Goal 1".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "deliverable.txt".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();

    sim.set_work_behavior(
        &wi.id,
        WorkDoubleBehavior::HangUntilNotify {
            started: started.clone(),
            release: release.clone(),
            inner: Box::new(WorkDoubleBehavior::Normal {
                delay_ms: 0,
                criterion_id: Some("C1".into()),
                artifact_name: "deliverable.txt".into(),
                artifact_version: "1.0.0".into(),
                tested_version: "1.0.0".into(),
                claimed_delivery_target: None,
                tokens: 50,
                cost_usd_micros: 50,
            }),
        },
    );

    let sched = kernel.scheduler.clone();
    let tick_fut = tokio::spawn(async move { sched.tick().await.unwrap() });
    started.notified().await;

    // While W_RACE is strictly InProgress, Owner pauses & revises goal!
    assert_eq!(
        kernel.store.get_work_item(&wi.id).unwrap().status,
        WorkItemStatus::InProgress
    );
    let (new_goal, _) = kernel
        .revisions
        .revise_goal(
            "TASK-RACE",
            &owner(),
            "New goal mid-flight".into(),
            vec![],
            vec![],
            vec![],
            "mid-flight pause".into(),
            RevisionDisposition::Pause,
            &kernel.budget,
        )
        .unwrap();
    assert_eq!(
        kernel.store.get_work_item(&wi.id).unwrap().status,
        WorkItemStatus::Paused
    );

    // Release old provider execution and await scheduler completion.
    release.notify_one();
    tick_fut.await.unwrap();

    // Old run MUST be archived, while W_RACE stays Paused (never overwritten to InReview/Accepted!).
    assert_eq!(
        kernel.store.get_work_item(&wi.id).unwrap().status,
        WorkItemStatus::Paused
    );
    assert_ne!(
        kernel.store.get_work_item(&wi.id).unwrap().goal_rev_id,
        new_goal.id
    );
    assert_eq!(
        kernel.store.list_runs_for_task("TASK-RACE").unwrap().len(),
        1
    );
}

#[tokio::test]
async fn p1_04_and_p1_05_hierarchical_leases_atomic_claim_and_budget_reservation() {
    let dir = TempDir::new().unwrap();
    let kernel = RuntimeKernel::open(dir.path()).unwrap();

    // Hierarchical lease conflict: repo:public ExclusiveWrite blocks repo:public/worktree-a.
    let parent_lease = kernel
        .leases
        .acquire_all(
            "T1",
            "holder-1",
            &[ResourceRequest {
                resource_id: "repo".into(),
                scope: "repo:public".into(),
                mode: LeaseMode::ExclusiveWrite,
                ttl_ms: 10_000,
            }],
        )
        .unwrap();
    let child_err = kernel.leases.acquire_all(
        "T2",
        "holder-2",
        &[ResourceRequest {
            resource_id: "repo".into(),
            scope: "repo:public/worktree-a".into(),
            mode: LeaseMode::ExclusiveWrite,
            ttl_ms: 10_000,
        }],
    );
    assert!(matches!(child_err, Err(RsiError::LeaseConflict { .. })));
    kernel
        .leases
        .release_all(&[parent_lease[0].id.clone()])
        .unwrap();

    // Expired unreleased ExclusiveWrite lease MUST block new writer until released/quarantined!
    let expired_lease = rsi_core::LeaseRecord {
        id: "lse_expired".into(),
        resource_id: "repo".into(),
        scope: "repo:public/worktree-a".into(),
        mode: LeaseMode::ExclusiveWrite,
        holder_id: "dead-writer".into(),
        task_id: "T1".into(),
        expires_at: Utc::now() - chrono::Duration::seconds(30),
        released: false,
        quarantined: false,
    };
    kernel.store.acquire_lease(&expired_lease).unwrap();
    let conflict_expired = kernel.leases.acquire_all(
        "T2",
        "holder-2",
        &[ResourceRequest {
            resource_id: "repo".into(),
            scope: "repo:public/worktree-a".into(),
            mode: LeaseMode::ExclusiveWrite,
            ttl_ms: 10_000,
        }],
    );
    assert!(matches!(
        conflict_expired,
        Err(RsiError::LeaseConflict { .. })
    ));

    // Parallel budget reservation: 1000 token limit; two 600-token items cannot both dispatch!
    let mut b_params = base_task_params("TASK-BUD", TaskKind::OneShot, 50);
    b_params.resources.max_tokens = Some(1000);
    b_params.resources.block_on_unknown_usage = true;
    kernel.create_task(b_params).unwrap();
    kernel
        .register_agent(
            Some("agt_bud".into()),
            "bud",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    let est_600 = ResourceUsage {
        tokens: MetricValue::Measured(600),
        cost_usd_micros: MetricValue::Measured(0),
        wall_ms: MetricValue::Measured(10),
        gpu_ms: MetricValue::Measured(0),
        external_requests: MetricValue::Measured(0),
    };
    for lid in ["WB1", "WB2"] {
        kernel
            .add_work_item(AddWorkItemParams {
                local_id: Some(lid.into()),
                task_id: "TASK-BUD".into(),
                title: lid.into(),
                description: lid.into(),
                role_id: "implementer".into(),
                assigned_agent_id: None,
                dependencies: vec![],
                resource_requests: vec![],
                expected_artifacts: vec![],
                acceptance_criterion_ids: vec![],
                estimated_usage: Some(est_600.clone()),
            })
            .unwrap();
    }

    let rep = kernel.scheduler.tick().await.unwrap();
    assert_eq!(rep.executed_run_ids.len(), 1);
    assert!(rep
        .skipped_due_to_conflict_or_budget
        .iter()
        .any(|s| s.contains("token usage+reserved")));

    // Direct BudgetExceeded assertion (with all permissions enabled).
    let bud_h = kernel
        .store
        .get_harness_revision(
            &kernel
                .store
                .get_task("TASK-BUD")
                .unwrap()
                .current_harness_rev_id,
        )
        .unwrap();
    let over_err = kernel.budget.reserve(
        "TASK-BUD",
        "res_over",
        &bud_h.resources,
        &ResourceUsage {
            tokens: MetricValue::Measured(950),
            cost_usd_micros: MetricValue::Measured(0),
            wall_ms: MetricValue::Measured(1),
            gpu_ms: MetricValue::Measured(0),
            external_requests: MetricValue::Measured(0),
        },
    );
    assert!(matches!(over_err, Err(RsiError::BudgetExceeded(_))));

    // Unknown usage under block_on_unknown_usage = true MUST block subsequent dispatches.
    kernel
        .budget
        .record_actual("TASK-BUD", Some("run_unk"), &ResourceUsage::default())
        .unwrap();
    let unk_err = kernel.budget.check_within_budget("TASK-BUD", &bud_h, 0);
    assert!(matches!(unk_err, Err(RsiError::BudgetExceeded(_))));
}

#[tokio::test]
async fn p1_08_local_cmd_timeout_quarantines_unconfirmed_exit_and_jsonrpc_stderr_timeout_safe() {
    let dir = TempDir::new().unwrap();
    let sim = Arc::new(TestDoubleProvider::new("test-double"));
    let reg = ProviderRegistry::new();
    reg.register(sim.clone());

    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();
    kernel
        .create_task(base_task_params("TASK-TO", TaskKind::OneShot, 50))
        .unwrap();
    kernel
        .register_agent(
            Some("agt_to".into()),
            "to",
            "test-double",
            vec!["implementer".into()],
        )
        .unwrap();

    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_TO".into()),
            task_id: "TASK-TO".into(),
            title: "Timeout work".into(),
            description: "Timeout".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![ResourceRequest {
                resource_id: "repo".into(),
                scope: "repo:public/worktree-to".into(),
                mode: LeaseMode::ExclusiveWrite,
                ttl_ms: 10_000,
            }],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    sim.set_work_behavior(
        &wi.id,
        WorkDoubleBehavior::SimulatedTimeout {
            exit_confirmed: false,
        },
    );
    kernel.scheduler.tick().await.unwrap();

    // Unconfirmed exit after timeout MUST quarantine the lease and mark Run Unknown!
    assert_eq!(
        kernel.store.get_work_item(&wi.id).unwrap().status,
        WorkItemStatus::Blocked
    );
    assert_eq!(
        kernel.store.list_runs_for_task("TASK-TO").unwrap()[0].status,
        RunStatus::Unknown
    );
    let lease_conflict = kernel.leases.acquire_all(
        "TASK-TO",
        "other",
        &[ResourceRequest {
            resource_id: "repo".into(),
            scope: "repo:public/worktree-to".into(),
            mode: LeaseMode::ExclusiveWrite,
            ttl_ms: 10_000,
        }],
    );
    assert!(matches!(
        lease_conflict,
        Err(RsiError::LeaseConflict { .. })
    ));

    // JSON-RPC plugin with short timeout must return timeout error cleanly instead of hanging.
    let bad_rpc = JsonRpcStdioProvider::with_timeout(
        "bad-rpc",
        r"C:\Windows\System32\cmd.exe",
        vec!["/C".into(), "echo".into(), "non-json-stdout".into()],
        Duration::from_millis(500),
    );
    let res = bad_rpc.probe().await;
    assert!(res.is_err());
}

#[tokio::test]
async fn p0_3_opus_principal_authority_blocks_agent_privilege_expansion_and_allows_unblock_rework()
{
    let dir = TempDir::new().unwrap();
    let kernel = RuntimeKernel::open(dir.path()).unwrap();
    let task = kernel
        .create_task(base_task_params("TASK-AUTH", TaskKind::OneShot, 50))
        .unwrap();
    let h = kernel
        .store
        .get_harness_revision(&task.current_harness_rev_id)
        .unwrap();

    let agent_principal = Principal::agent("agt_worker", Some("implementer".into()));

    // Agent CANNOT revise user goal.
    let err_goal = kernel.revisions.revise_goal(
        "TASK-AUTH",
        &agent_principal,
        "Loosen goal".into(),
        vec![],
        vec![],
        vec![],
        "agent attempt".into(),
        RevisionDisposition::Continue,
        &kernel.budget,
    );
    assert!(matches!(err_goal, Err(RsiError::PermissionDenied(_))));

    // Agent CANNOT raise budget or expand providers.
    let mut expanded_cap = h.capabilities.clone();
    expanded_cap.allowed_providers.push("codex".into());
    let err_cap = kernel.revisions.revise_harness(
        "TASK-AUTH",
        &agent_principal,
        None,
        None,
        Some(expanded_cap),
        None,
        None,
        None,
        None,
        "agent expand".into(),
        RevisionDisposition::Continue,
        &kernel.budget,
    );
    assert!(matches!(err_cap, Err(RsiError::PermissionDenied(_))));

    // Unblock + rework flow (P1-9).
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W1".into()),
            task_id: "TASK-AUTH".into(),
            title: "Will reject".into(),
            description: "Attempt 1".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "missing.txt".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C1".into()],
            estimated_usage: None,
        })
        .unwrap();

    let (rejected_wi, _) = kernel.evaluate_work_item(&wi.id, &reviewer()).unwrap();
    assert_eq!(rejected_wi.status, WorkItemStatus::Rejected);

    let rework = kernel
        .create_rework_work_item(&wi.id, &owner(), "W1-rework", "Fix missing artifact")
        .unwrap();
    assert_eq!(rework.parent_work_item_id.as_deref(), Some(wi.id.as_str()));
    assert_eq!(rework.status, WorkItemStatus::Ready);

    let unblocked = kernel
        .unblock_work_item(&wi.id, &owner(), "retry allowed")
        .unwrap();
    assert_eq!(unblocked.status, WorkItemStatus::Ready);

    // Concurrent single-instance DataDirLock blocks second RuntimeKernel::open on same dir!
    let second_open = RuntimeKernel::open(dir.path());
    assert!(matches!(second_open, Err(RsiError::LockUnavailable(_))));
    let _ = sha256_hex(b"ok");
}

#[tokio::test]
async fn m1_01_dsh_provider_worktree_ledger_and_env_isolation() {
    let dir = TempDir::new().unwrap();
    let dsh_state = TempDir::new().unwrap();
    let worktree = TempDir::new().unwrap();
    let bridge_dir = TempDir::new().unwrap();
    let mock_bridge = bridge_dir.path().join("mock_dsh_bridge.py");

    let script = r#"import json, os, sys
from pathlib import Path

args = sys.argv[1:]
sub = args[0]

def get_arg(flag):
    if flag in args:
        return args[args.index(flag) + 1]
    return None

if sub == "doctor":
    print(json.dumps({
        "deepseek_harness_installed": True,
        "dsh_bin_found": True,
        "provider": "local-free",
        "model": "deepseek-v4-flash",
    }))
    sys.exit(0)

if sub == "turn":
    for secret_key in ("LLMRSI_OWNER_TOKEN", "LLMRSI_OWNER_TOKEN_FILE", "LLMRSI_DATA_DIR"):
        if secret_key in os.environ:
            sys.stderr.write(f"credential leaked: {secret_key}\n")
            sys.exit(2)
    state_dir = Path(get_arg("--state-dir"))
    run_key = get_arg("--run-key")
    workdir = Path(get_arg("--workdir"))
    prompt_file = Path(get_arg("--prompt-file"))
    prompt_text = prompt_file.read_text(encoding="utf-8")

    (workdir / "patched_by_dsh.txt").write_text("dsh applied change\n" + prompt_text, encoding="utf-8")
    result_file = state_dir / f"{run_key}.result.txt"
    events_file = state_dir / f"{run_key}.events.jsonl"
    result_file.write_text("Applied patch in workdir", encoding="utf-8")
    summary = {
        "run_key": run_key,
        "session_id": "ses_local_dsh_1",
        "finish_reason": "stop",
        "elapsed_seconds": 0.12,
        "result_file": str(result_file),
        "events_file": str(events_file),
    }
    events_file.write_text(json.dumps({"kind": "turn/summary", **summary}) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    sys.exit(0)

sys.exit(1)
"#;
    std::fs::write(&mock_bridge, script).unwrap();

    let mut dsh_cfg = DshConfig::new(dsh_state.path(), worktree.path());
    dsh_cfg.bridge_bin = mock_bridge.clone();
    dsh_cfg.provider = Some("local-free".into());
    dsh_cfg.model = Some("deepseek-v4-flash".into());
    let dsh = Arc::new(DshProvider::with_config(dsh_cfg));

    let probe = dsh.probe().await.unwrap();
    assert!(probe.reachable, "expected reachable: {}", probe.detail);
    assert!(probe.verified, "expected verified: {}", probe.detail);

    let reg = ProviderRegistry::with_defaults();
    reg.register(dsh.clone());
    let kernel = RuntimeKernel::open_with_providers(dir.path(), reg).unwrap();

    let mut params = base_task_params("TASK-DSH", TaskKind::OneShot, 100);
    params.allowed_providers = vec!["dsh".into()];
    params.allow_external_dispatch = true;
    params.acceptance_criteria = vec![AcceptanceCriterion {
        id: "C-OBS".into(),
        description: "Requires kernel-observed test pass".into(),
        min_evidence_origin: EvidenceOrigin::Observed,
        requires_verified: true,
        requires_independent_review: true,
        verification_kind: Default::default(),
    }];
    kernel.create_task(params).unwrap();
    kernel
        .register_agent(
            Some("agt_dsh".into()),
            "dsh-implementer",
            "dsh",
            vec!["implementer".into()],
        )
        .unwrap();

    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W_DSH".into()),
            task_id: "TASK-DSH".into(),
            title: "Modify worktree via local DSH".into(),
            description: "Write patched_by_dsh.txt".into(),
            role_id: "implementer".into(),
            assigned_agent_id: Some("agt_dsh".into()),
            dependencies: vec![],
            resource_requests: vec![ResourceRequest {
                resource_id: "workspace".into(),
                scope: "repo:worktree-a".into(),
                mode: LeaseMode::ExclusiveWrite,
                ttl_ms: 30_000,
            }],
            expected_artifacts: vec![ExpectedArtifactSpec {
                name: "dsh-result.txt".into(),
                kind: ArtifactKind::Report,
                required_version: "1.0.0".into(),
                delivery_target: None,
            }],
            acceptance_criterion_ids: vec!["C-OBS".into()],
            estimated_usage: None,
        })
        .unwrap();

    let rep = kernel.scheduler.tick().await.unwrap();
    assert_eq!(rep.review_ready_work_items, vec![wi.id.clone()]);
    assert!(worktree.path().join("patched_by_dsh.txt").is_file());

    let ops = kernel.store.list_operations(Some("TASK-DSH")).unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].kind, "submit_work");
    assert_eq!(ops[0].state, OperationState::Confirmed);
    assert!(ops[0].one_shot_strict);

    let arts = kernel.store.list_artifacts_for_work_item(&wi.id).unwrap();
    assert!(arts.iter().any(|a| a.name == "dsh-result.txt"));
    assert!(arts.iter().any(|a| a.name == "dsh-events.jsonl"));

    // DSH self-reported evidence is Estimated (not Observed).
    let evs = kernel.store.list_evidences_for_work_item(&wi.id).unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].origin, EvidenceOrigin::Estimated);

    // Readonly reconciliation works from DSH local events.jsonl ledger.
    let q = dsh
        .query_operation_readonly(rsi_protocol::OperationQueryRequest {
            operation_id: ops[0].id.clone(),
            idempotency_key: ops[0].idempotency_key.clone(),
            remote_op_id: ops[0].remote_op_id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(q.observation, RemoteOpObservation::ConfirmedSuccess);
}

#[tokio::test]
async fn m1_02_kernel_evaluator_rejects_failing_candidate_and_measures_v0_baseline() {
    let rsi_bin = find_compiled_bin("rsi", "rsi-cli", "rsi");
    let dir = TempDir::new().unwrap();
    let worktree = TempDir::new().unwrap();
    let kernel = RuntimeKernel::open(dir.path()).unwrap();
    let mut params = base_task_params("TASK-EVAL", TaskKind::LongRunning, 100);
    params.allow_proposals = true;
    params.allow_self_modification = true;
    kernel.create_task(params).unwrap();
    let wi = kernel
        .add_work_item(AddWorkItemParams {
            local_id: Some("W1".into()),
            task_id: "TASK-EVAL".into(),
            title: "Candidate eval".into(),
            description: "Test evaluator".into(),
            role_id: "implementer".into(),
            assigned_agent_id: None,
            dependencies: vec![],
            resource_requests: vec![],
            expected_artifacts: vec![],
            acceptance_criterion_ids: vec![],
            estimated_usage: None,
        })
        .unwrap();

    let (pass_prog, pass_args, fail_prog, fail_args): (PathBuf, Vec<String>, PathBuf, Vec<String>) =
        if cfg!(windows) {
            (
                PathBuf::from(r"C:\Windows\System32\cmd.exe"),
                vec![
                    "/C".into(),
                    "echo test eval_smoke_1 ... ok & echo test result: ok. 1 passed; 0 failed;"
                        .into(),
                ],
                PathBuf::from(r"C:\Windows\System32\cmd.exe"),
                vec!["/C".into(), "exit".into(), "1".into()],
            )
        } else {
            (
                PathBuf::from("/bin/sh"),
                vec![
                    "-c".into(),
                    "echo 'test eval_smoke_1 ... ok'; echo 'test result: ok. 1 passed; 0 failed;'"
                        .into(),
                ],
                PathBuf::from("/bin/false"),
                vec![],
            )
        };

    let mut base_spec = CandidateEvalSpec::for_worktree(worktree.path());
    base_spec.binary_override = Some(rsi_bin.clone());
    base_spec.bench_samples = 3;
    base_spec.test_cmd = Some((pass_prog.clone(), pass_args.clone()));
    let baseline = kernel
        .upgrade
        .measure_release_baseline("V0.0.0", &base_spec, &kernel.blobs)
        .unwrap();
    assert!(baseline.build_ok);
    assert!(baseline.tests_ok);
    assert!(baseline.handoff_recovery_wall_ms > 0);

    // Candidate with failing test command MUST be rejected by kernel evaluator and blocked from switching.
    let prop_bad = kernel
        .upgrade
        .propose_change(
            "TASK-EVAL",
            ImprovementLevel::L4Kernel,
            "scheduler",
            "Broken patch",
            "N/A",
            "N/A",
            "Kernel eval",
            "Switch",
            "Rollback",
        )
        .unwrap();
    let rel_bad = kernel
        .upgrade
        .register_candidate_release(
            &prop_bad.id,
            "V1-fail",
            Some(rsi_bin.display().to_string()),
            None,
        )
        .unwrap();
    let mut bad_spec = CandidateEvalSpec::for_worktree(worktree.path());
    bad_spec.binary_override = Some(rsi_bin.clone());
    bad_spec.bench_samples = 3;
    bad_spec.test_cmd = Some((fail_prog, fail_args));
    let bad_rep = kernel
        .upgrade
        .evaluate_candidate_worktree(
            &rel_bad.id,
            "TASK-EVAL",
            &wi.id,
            &bad_spec,
            None,
            &kernel.blobs,
        )
        .unwrap();
    assert_eq!(bad_rep.evaluation.verdict, EvaluationVerdict::Rejected);
    assert!(!bad_rep.regressions.is_empty());

    kernel
        .upgrade
        .shadow_verify_candidate(&rel_bad.id, ShadowGuard::default())
        .await
        .unwrap();
    let switch_err = kernel
        .upgrade
        .controlled_switch(&rel_bad.id, &owner(), "should fail")
        .unwrap_err();
    assert!(matches!(switch_err, RsiError::AcceptanceRejected(_)));

    // Passing candidate succeeds.
    let prop_ok = kernel
        .upgrade
        .propose_change(
            "TASK-EVAL",
            ImprovementLevel::L4Kernel,
            "scheduler",
            "Valid patch",
            "Improved",
            "Low",
            "Kernel eval",
            "Switch",
            "Rollback",
        )
        .unwrap();
    let rel_ok = kernel
        .upgrade
        .register_candidate_release(
            &prop_ok.id,
            "V1-ok",
            Some(rsi_bin.display().to_string()),
            None,
        )
        .unwrap();
    let mut ok_spec = CandidateEvalSpec::for_worktree(worktree.path());
    ok_spec.binary_override = Some(rsi_bin.clone());
    ok_spec.bench_samples = 3;
    ok_spec.test_cmd = Some((pass_prog, pass_args));
    let ok_rep = kernel
        .upgrade
        .evaluate_candidate_worktree(
            &rel_ok.id,
            "TASK-EVAL",
            &wi.id,
            &ok_spec,
            None,
            &kernel.blobs,
        )
        .unwrap();
    assert_eq!(ok_rep.evaluation.verdict, EvaluationVerdict::Accepted);
    assert!(ok_rep.regressions.is_empty());

    kernel
        .upgrade
        .shadow_verify_candidate(&rel_ok.id, ShadowGuard::default())
        .await
        .unwrap();
    let active = kernel
        .upgrade
        .controlled_switch(&rel_ok.id, &owner(), "kernel eval passed")
        .unwrap();
    assert_eq!(active.state, ReleaseState::Active);
}
