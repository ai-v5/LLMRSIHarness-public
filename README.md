# LLMRSIHarness

> **设计初衷 / Design Intent**: 构建一个**以任务为中心、可审计、可崩溃恢复、不靠人类兜底**的通用递归自我改进（Recursive Self-Improvement, RSI）运行时内核。  
> Building a **task-centered, auditable, crash-safe, unattended** general-purpose Recursive Self-Improvement (RSI) runtime kernel written in Rust.

---

## 为什么做这个项目 / Why LLMRSIHarness?

现有的多数 AI Coding Agent 只是“一次性对话工具”：跑完一轮就停、没有独立验证基准、缺乏预算与权限边界、崩溃后状态丢失，也很难让 AI 团队安全地持续优化系统自身或底层算子/调度器。

**LLMRSIHarness** 的初衷，是把“让 AI 自主递归改进任意目标”变成一个**工程化、可验证、可长期无人值守运行**的系统级原语：

Most AI coding agents stop after a single turn, lack independent evaluation baselines, have no cryptographic/budget guardrails, and lose state across crashes. **LLMRSIHarness** turns autonomous recursive improvement into an engineering-grade runtime where AI agents continuously improve arbitrary targets—operators, schedulers, dashboards, compute pools, and the harness itself—under strict verification gates.

---

## 核心设计原则 / Core Design Principles

1. **可信评估与权限面分离（Trusted Evaluation & Authority Plane vs. Untrusted Evolution Plane）**
   - 核心控制面与评估/账本逻辑通过 `L4B_CORE_PREFIXES` 强制隔离保护，禁止候选版本暗中修改评测规则。
   - 目标契约（`GoalContract`）与外部评测包（`PackManifest`）使用 Owner HMAC-SHA256 签名冻结；测试 Holdout 加密存储并在评测时通过 stdin 管道投递，防止泄露到候选工作区。
   - 所有晋升必须通过配对 ABBA 统计检验（Mann-Whitney U + Bonferroni 校正 + Holdout 不退化约束），拒绝“无增益自举”与虚假指标刷分。

2. **一次一密防重放、崩溃恢复与无限阶段休眠模式（Crash-Safe One-Shot & Infinite Stage-Rest-Wake Mode）**
   - SQLite WAL 承载唯一权威状态与幂等操作账本，支持五类轮次中断点自动恢复，确保重启不丢失上下文、不重复误派单。
   - 内置 **Infinite Mode**：每个阶段完成后自动进入可持久化、可被 `STOP` 信号秒级打断的休眠期（`Resting`，休息 *X* 分钟）；到期唤醒后重新读取最新数据库状态，理性裁决是 **继续下一阶段（`Continue`）**、**等待条件解除后继续休息（`RestAgain`）**，还是 **终止（`Stop`）**。

3. **通用任务可视化与 Presenter 智能体角色（Universal Real-Time Observability & Presenter Agent）**
   - 看板服务端以只读 WAL 模式运行，不争抢内核锁，通过 HTTP + SSE 提供秒级更新。
   - 每个 RSI 任务团队原生配备 `presenter` 角色，将任意领域的专业指标与工作进展翻译为统一的 `PresenterViewSpec`（`rsi.presenter.v1`），让人类始终直观掌握智能体协作关系、实验曲线与资源消耗。

4. **可扩展的外部评测包与 Provider 协议（Declarative Domain Packs & Pluggable Providers）**
   - 通过声明式 TOML/JSON `DeclarativeDomainPack` 和 `rsi.provider.v1` JSON-RPC stdio 协议接入任意领域的评测器与智能体执行后端，无需修改内核代码。

---

## Workspace Crates

- [`crates/rsi-core`](crates/rsi-core): Domain entities (`Task`, `WorkItem`, `GoalContract`, `PackManifest`, `TargetLoopState`, `TargetRoundAuditRecord`), RFC 2104 HMAC-SHA256 / Encrypt-then-MAC helpers, `Principal` authority, `PlaneIdentity` / `authorize_plane_action` permission matrix, `L4B_CORE_PREFIXES` immutable core boundary, default-deny writable allowlists, and `RsiError`.
- [`crates/rsi-protocol`](crates/rsi-protocol): `Provider` trait (`workspace_path`, `handoff_context`), `ProviderTrustClass`, `AuthorizationGrant`, `rsi.provider.v1` JSON-RPC stdio types, and `HandoffPacket`.
- [`crates/rsi-storage`](crates/rsi-storage): Single-instance `DataDirLock`, SQLite WAL schema v2 (`pack_manifests`, `goal_contracts`, `agent_charters`, `escalations`, `target_loop_states`, and atomic CAS `atomic_commit_candidate_decision`), encrypted `HoldoutVault` (`rev_<n>.enc.json` + isolated `vault_master.key` + Owner HMAC signing/verification), and SHA-256 `BlobStore`.
- [`crates/rsi-evaluation`](crates/rsi-evaluation): `AcceptanceEngine`, `ExperimentEngine` (Mann-Whitney U + Bonferroni correction), `RubricJudgeEngine` (multi-judge swapped-order pairwise aggregation + human Cohen's kappa + delayed proxy calibration), and kernel-side checksum/delivery verifiers.
- [`crates/rsi-providers`](crates/rsi-providers): `TestDoubleProvider` / `FaultInjectingProvider`, `LocalCommandProvider`, `JsonRpcStdioProvider` (`rsi-echo-plugin`), `DshProvider` (optional external bridge adapter), and `Unverified` provider skeletons (`CodexCliProvider`, `AntigravityProvider`).
- [`crates/rsi-runtime`](crates/rsi-runtime): `RuntimeKernel`, `git_ops`, `AutonomousController`, `UpgradeSupervisor`, `DomainPack` (`OperatorDomainPack`, `SchedulerPolicyDomainPack`, `SelfHarnessDomainPack`), `DeclarativeDomainPack` (external TOML/JSON + stdin holdout pipe delivery + `PackRegistry`), `GoalCompiler` + `PortfolioAllocator`, `AgentCharterManager`, `SessionWatchdog`, `AgentToolGateway`, and `GeneralRsiEngine` (`decide_and_apply_candidate` + resumable `TargetLoopState`).
- [`crates/rsi-dashboard`](crates/rsi-dashboard): Read-only SQLite WAL reader (`DashboardReader`, lock-free alongside running kernel), zero-dependency HTTP/1.1 + SSE server (`/`, `/tasks/<id>`, `/api/health`, `/api/overview`, `/api/tasks/<id>`, `/api/stream`), `PresenterViewSpec` (`rsi.presenter.v1`) universal renderer contract with automatic fallback synthesis, and embedded single-file UI (`assets/index.html`).
- [`crates/rsi-cli`](crates/rsi-cli): `rsi` CLI (`init`, `task`, `work`, `run`, `pack`, `holdout`, `goal-contract`, `target`, `trusted-plane`, `autonomy`, `dashboard`) and `rsi-supervisor`.

---

## Included Examples & Utilities

- [`examples/task000_bootstrap.toml`](examples/task000_bootstrap.toml): Synthetic bootstrap specification for `TASK-000` (harness self-development workflow).
- [`examples/vis_dashboard_pack/`](examples/vis_dashboard_pack/): External declarative evaluator pack (`pack.toml`, `eval_dashboard.py`, `holdout.json`, `selfcheck/`) verifying single-file HTML5, zero external CDN URLs, XSS-safe escaping, live HTTP/SSE push latency, and hidden holdout rendering.
- [`scripts/session_token_report.py`](scripts/session_token_report.py): Read-only local session token usage & cache-efficiency diagnostic CLI across local coding-agent logs.
- [`scripts/test-fast.ps1`](scripts/test-fast.ps1) / [`scripts/test-full.ps1`](scripts/test-full.ps1): Fast and parallel full workspace test runners (PowerShell).

---

## Quickstart: Build & Test

Requires Rust stable (`edition = "2021"`) and Python 3.11+ (for declarative evaluator pack tests).

```bash
# Build workspace binaries
cargo build -p rsi-providers --bin rsi-echo-plugin
cargo build -p rsi-cli --bin rsi --bin rsi-supervisor

# Lint & test the full workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Real-Time Visualization & Presenter Agent

```bash
# Initialize a fresh data directory outside the Git repository (generates a local owner token alongside data)
rsi --data-dir ../rsi-runtime/data init

# Start read-only live HTTP + SSE dashboard alongside active RSI runs (no DataDirLock contention)
rsi --data-dir ../rsi-runtime/data dashboard --bind 127.0.0.1 --port 18910 --poll-ms 400

# Create a task with default presenter role and publish a domain-agnostic PresenterViewSpec artifact
rsi --data-dir ../rsi-runtime/data --principal-kind owner --principal-id owner --owner-token-file ../rsi-runtime/owner.token \
  task create --id MY-TASK --title "Optimize target" --objective "Continuously improve target under holdout gates" --with-presenter-role
rsi --data-dir ../rsi-runtime/data target publish-view --task-id MY-TASK --spec dashboard-view.json --agent-id agt_presenter
```

### Infinite Mode (Stage -> Rest X Minutes -> Wake & Decide)

```bash
rsi --data-dir ../rsi-runtime/data target run-loop \
  --task-id TASK-VIS-DASHBOARD --goal-contract-id <GCON_ID> --pack-id <PACK_ID> \
  --candidate-rel-path index.html --workspace-root <WS_ROOT> --eval-dir <EVAL_DIR> \
  --infinite --rest-minutes 5 --sync-active-best-to <LIVE_UI_PATH>
```

- Continuous stages count attempted steps, including rejected candidates.
- Supports `--rest-minutes <F64>` / `--rest-secs <U64>`, `--steps-per-stage`, `--total-max-generations`, `--max-cycles`, `--wait-for-changes`, `--sync-active-best-to`, and interruptible shutdown via `<DATA_DIR>/STOP` (`--stop-file`).
- Persists `TargetLoopPhase::Resting`, `next_wake_at`, `last_wake_decision` (`Continue | RestAgain | Stop`), `last_change_fingerprint`, and `wake_history` in SQLite for live dashboard display.

### Execution Prompt Budgeting & Candidate Feedback

- **Original vs. Execution Work Items**: Full task rules stay intact in `WorkItem.description` and `rules.md` (`working_rules_range`). When dispatching through a bounded bridge, the scheduler builds an execution prompt capped at **32 KiB** (removing JSON indentation, trimming older completed context first, and rejecting locally if mandatory fields do not fit) while recording `raw_prompt_bytes`, `execution_prompt_bytes`, and `execution_prompt_sha256` on the run record.
- **Candidate & Attempt Feedback**: Repeated identical/flat rejected candidates surface structured `CandidateFeedback` / `AttemptFeedback` prompts without altering evaluation, promotion, pause, or budget invariants.

---

## Capability Status Matrix

| Capability | Status | Scope & What Is Verified |
|---|---|---|
| Kernel SQLite WAL ledger, Leases, Budgets, DAG, CAS Pointers | **Real (Verified)** | Atomic transactions, idempotency keys, single-TX pointer/goal/harness/eval-policy/contract drift CAS (`atomic_commit_candidate_decision`), crash recovery (`m0_acceptance`, `unattended_rsi`, `m_trust_02`) |
| Keyed Owner HMAC Signatures (`PackManifest`, `GoalContract`, `AgentCharter`) & Encrypted `HoldoutVault` | **Real (Verified)** | Keyed HMAC-SHA256 (`vault_master.key` outside `state.db`), encrypted `.enc.json` holdout storage, `--holdout-stdin` pipe delivery without temp plaintext (`m_trust_01`) |
| L4b Immutable Core Boundary, Tighten-Only Contract & Workspace Diff | **Real (Verified)** | Directory-wide `L4B_CORE_PREFIXES` (`rsi-core/`, `rsi-storage/`, `rsi-evaluation/` + runtime decision/ledger/recovery/CLI control-plane files), workspace rogue-file walk, tighten-only `min_relative_gain`/`reject_if_gain_gt`/`alpha`/`samples` enforcement (`m_trust_02`) |
| Unified Target Decision (`decide_and_apply_candidate`) & 5-Point Mid-Round Crash Recovery | **Real (Verified)** | All 5 mid-round interruption points (`LockedParent`, `Dispatched` w/ `Unknown` op or already-succeeded `Run`, `Evaluating` w/o decision, post-commit missing `round_history` backfill, `Paused` awaiting Owner approval), structured `stop_reason`, cross-task isolation (`m1_01`–`m1_04`) |
| Real-Time Dashboard & Universal Presenter Agent (`crates/rsi-dashboard`) | **Real (Verified)** | Read-only WAL reader + SSE `/api/stream` push latency verified (`dashboard_live`), external `vis_dashboard_pack` self-check & holdout verification |
| Infinite Mode (`run_infinite_target_loop` / `--infinite`) | **Real (Verified)** | Crash-safe `Resting` phase, lock-releasing CLI rest, `evaluate_infinite_wake` (`Continue | RestAgain | Stop`), `--wait-for-changes` fingerprint gating, `STOP`-file interruptible sleep (`infinite_mode`) |
| Operator & Scheduler Domain Packs (`OperatorDomainPack`, `SchedulerPolicyDomainPack`) | **Mechanism Verified (CPU / Synthetic Replay)** | Interleaved ABBA timing, timed-output verification, per-shape + overall `min_holdout_gain` & non-regression gates; deterministic discrete-event replay with distinct visible vs. holdout traces |
| Self-Improvement (`TASK-000` / `SelfHarnessDomainPack`) | **Offline Real-Build Verified** | Real `cargo build` / `cargo test`, detached eval checkouts, `rsi-supervisor` binary switch & rollback (`u01_r`, `u04_r`, `gen_04`) |
| Non-Numeric Rubric & Human/Proxy Calibration | **Mechanism Verified (Synthetic Votes)** | Pairwise swapped-order aggregation, separation checks, swap-bias & single-class rejection (`rubric`, `arb_05`, `arb_06`) |
| OS-Level Multi-User Sandbox Isolation & Audited Crypto Crates | **Not Yet Adopted (Prototype Boundary)** | Current enforcement is application-layer (`PlaneIdentity`, key-file ACLs, git worktree isolation, optional `ExternalSandbox` wrapper) with a custom Encrypt-then-MAC construction in `crates/rsi-core/src/id.rs`; OS multi-user accounts, asymmetric `ed25519`, and audited AEAD (`chacha20poly1305`) are not yet integrated |

---

## Security & Scope Notice

This repository contains the open-source core runtime kernel, dashboard, CLI, and general-purpose examples. Private operational deployments, cluster-specific playbooks, and domain-proprietary benchmark harnesses are intentionally excluded.

Please note the prototype security boundary documented above: before exposing untrusted agents to sensitive host environments, pair `LLMRSIHarness` with OS-level container/VM/user isolation (`ExternalSandbox`).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
