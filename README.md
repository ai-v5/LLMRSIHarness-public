# LLMRSIHarness

<p align="center">
  <a href="#中文"><strong>中文</strong></a> ·
  <a href="#english"><strong>English</strong></a> ·
  <a href="https://ai-v5.github.io/LLMRSIHarness-public/"><strong>项目主页 / Live Site</strong></a> ·
  <a href="LICENSE"><strong>Apache-2.0</strong></a>
</p>

---

<a id="中文"></a>

# 中文

> **设计初衷**：构建一个**以任务为中心、可审计、可崩溃恢复、不靠人类兜底**的通用递归自我改进（Recursive Self-Improvement, RSI）运行时内核（Rust 实现）。

- 🌐 **项目交互展示页（GitHub Pages）**：https://ai-v5.github.io/LLMRSIHarness-public/

## 为什么做这个项目

现有的多数 AI Coding Agent 只是“一次性对话工具”：跑完一轮就停、没有独立验证基准、缺乏预算与权限边界、崩溃后状态丢失，也很难让 AI 团队安全地持续优化系统自身或底层算子、调度器与界面。

**LLMRSIHarness** 的目标，是把“让 AI 自主递归改进任意目标”变成一个**工程化、可验证、可长期无人值守运行**的系统级原语：把可信控制面与不可信演化面彻底隔离，以 SQLite WAL 账本和严格统计门禁驱动多轮自主演进，而不是靠人工盯盘兜底。

## 核心设计原则

1. **可信评估与权限面分离（Trusted Authority Plane vs. Untrusted Evolution Plane）**
   - 核心控制面与评估/账本代码由 `L4B_CORE_PREFIXES` 强制隔离保护，禁止候选版本暗中修改评测规则或控制面逻辑。
   - 目标契约（`GoalContract`）、智能体章程（`AgentCharter`）与外部评测包（`PackManifest`）使用 Owner HMAC-SHA256 签名冻结；保留集（Holdout）加密存储于 `HoldoutVault`，评测时通过 `--holdout-stdin` 管道投递，防止明文泄露到候选工作区。
   - 候选晋升须通过配对 ABBA 统计检验（Mann-Whitney U + Bonferroni 校正 + Holdout 不退化约束），拒绝无增益自举与刷分作弊。

2. **一次一密防重放、五点崩溃恢复与无限休眠模式（Crash-Safe One-Shot & Infinite Mode）**
   - SQLite WAL 作为唯一权威状态与幂等操作账本，结合单事务 CAS（`atomic_commit_candidate_decision`），覆盖五类轮次中断点自动恢复，确保重启不丢上下文、不对未知外部效果盲目重放。
   - 内置 **Infinite Mode（阶段执行 → 休眠 X 分钟 → 唤醒裁决）**：每个阶段完成后释放锁并持久化 `TargetLoopPhase::Resting`；可由 `STOP` 信号即时打断；唤醒后重读最新权威数据库与变更指纹，理性决定继续（`Continue`）、继续休眠（`RestAgain`）或停止（`Stop`）。

3. **无锁实时可视化与 Presenter 角色（Zero-Lock Dashboard & Presenter Agent）**
   - 看板服务端以只读 SQLite WAL 模式运行，不争抢内核 `DataDirLock`，通过零依赖 HTTP/1.1 + SSE 提供秒级实时推送。
   - 每个 RSI 任务团队可原生配备 `presenter` 角色，将任意领域的专业指标与工作进展转化为统一的 `PresenterViewSpec`（`rsi.presenter.v1`），无需为每个领域手写前端即可可视化进展。

4. **声明式外部评测包与可插拔 Provider 协议**
   - 通过外部 TOML/JSON `DeclarativeDomainPack` 和 `rsi.provider.v1` JSON-RPC stdio 协议接入任意领域的评测器与智能体执行后端，无需修改内核代码。

## 工作区架构（Workspace Crates）

- [`crates/rsi-core`](crates/rsi-core)：核心领域模型（`Task`、`WorkItem`、`GoalContract`、`PackManifest`、`TargetLoopState`、`TargetRoundAuditRecord`）、RFC 2104 HMAC-SHA256 与 Encrypt-then-MAC 工具、`Principal` 权限体系、`PlaneIdentity` / `authorize_plane_action` 权限矩阵、`L4B_CORE_PREFIXES` 不可变核心边界、默认拒绝的写白名单及 `RsiError`。
- [`crates/rsi-protocol`](crates/rsi-protocol)：`Provider` 抽象（`workspace_path`、`handoff_context`）、`ProviderTrustClass`、`AuthorizationGrant`、`rsi.provider.v1` JSON-RPC stdio 协议类型与 `HandoffPacket`。
- [`crates/rsi-storage`](crates/rsi-storage)：单实例 `DataDirLock`、SQLite WAL v2 模式（`pack_manifests`、`goal_contracts`、`agent_charters`、`escalations`、`target_loop_states` 与单事务 CAS `atomic_commit_candidate_decision`）、加密 `HoldoutVault`（`rev_<n>.enc.json` + 独立 `vault_master.key` + Owner HMAC 验签）与 SHA-256 `BlobStore`。
- [`crates/rsi-evaluation`](crates/rsi-evaluation)：`AcceptanceEngine`、`ExperimentEngine`（Mann-Whitney U + Bonferroni 校正）、`RubricJudgeEngine`（多裁判交换顺序两两聚合 + 人工 Cohen's kappa + 延迟代理校准）及内核侧校验和/交付验证器。
- [`crates/rsi-providers`](crates/rsi-providers)：`TestDoubleProvider` / `FaultInjectingProvider`、`LocalCommandProvider`、`JsonRpcStdioProvider`（`rsi-echo-plugin`）、`DshProvider`（可选外部 bridge 适配器）以及 `Unverified` Provider 骨架（`CodexCliProvider`、`AntigravityProvider`）。
- [`crates/rsi-runtime`](crates/rsi-runtime)：`RuntimeKernel`、`git_ops`、`AutonomousController`、`UpgradeSupervisor`、`DomainPack`（`OperatorDomainPack`、`SchedulerPolicyDomainPack`、`SelfHarnessDomainPack`）、`DeclarativeDomainPack`（外部 TOML/JSON + stdin Holdout 管道投递 + `PackRegistry`）、`GoalCompiler` + `PortfolioAllocator`、`AgentCharterManager`、`SessionWatchdog`、`AgentToolGateway` 与 `GeneralRsiEngine`。
- [`crates/rsi-dashboard`](crates/rsi-dashboard)：只读 SQLite WAL 读取器（`DashboardReader`）、零依赖 HTTP/1.1 + SSE 服务（`/`、`/tasks/<id>`、`/api/health`、`/api/overview`、`/api/tasks/<id>`、`/api/stream`）、`PresenterViewSpec`（`rsi.presenter.v1`）通用渲染契约及内置单文件前端（`assets/index.html`）。
- [`crates/rsi-cli`](crates/rsi-cli)：`rsi` 命令行工具（`init`、`task`、`work`、`run`、`pack`、`holdout`、`goal-contract`、`target`、`trusted-plane`、`autonomy`、`dashboard`）与 `rsi-supervisor` 进程切换守护器。

## 内置示例与脚本

- [`examples/task000_bootstrap.toml`](examples/task000_bootstrap.toml)：`TASK-000`（Harness 自举演进）安全合成引导配置。
- [`examples/vis_dashboard_pack/`](examples/vis_dashboard_pack/)：外部声明式看板评测包（`pack.toml`、`eval_dashboard.py`、`holdout.json`、`selfcheck/`），验证单文件 HTML5、零外部 CDN、XSS 防护、HTTP/SSE 推送延迟及隐藏保留集渲染。
- [`scripts/session_token_report.py`](scripts/session_token_report.py)：只读本地编码代理日志 Token 消耗与缓存效率诊断脚本。
- [`scripts/test-fast.ps1`](scripts/test-fast.ps1) / [`scripts/test-full.ps1`](scripts/test-full.ps1)：快速与并行全量测试脚本（PowerShell）。

## 快速开始

环境要求：Rust stable（`edition = "2021"`）及 Python 3.11+（用于声明式评测包测试）。

```bash
# 编译核心二进制
cargo build -p rsi-providers --bin rsi-echo-plugin
cargo build -p rsi-cli --bin rsi --bin rsi-supervisor

# 静态检查与全量工作区测试
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 实时可视化看板与 Presenter 角色

```bash
# 在 Git 仓库之外初始化独立数据目录（同时在同级生成 owner.token）
rsi --data-dir ../rsi-runtime/data init

# 启动只读 HTTP + SSE 实时看板（与运行中的内核无锁冲突）
rsi --data-dir ../rsi-runtime/data dashboard --bind 127.0.0.1 --port 18910 --poll-ms 400

# 创建带默认 presenter 角色的任务，并发布领域无关的 PresenterViewSpec 视图产物
rsi --data-dir ../rsi-runtime/data --principal-kind owner --principal-id owner --owner-token-file ../rsi-runtime/owner.token \
  task create --id MY-TASK --title "Optimize target" --objective "Continuously improve target under holdout gates" --with-presenter-role
rsi --data-dir ../rsi-runtime/data target publish-view --task-id MY-TASK --spec dashboard-view.json --agent-id agt_presenter
```

### Infinite Mode（阶段执行 → 休眠 → 唤醒裁决）

```bash
rsi --data-dir ../rsi-runtime/data target run-loop \
  --task-id TASK-VIS-DASHBOARD --goal-contract-id <GCON_ID> --pack-id <PACK_ID> \
  --candidate-rel-path index.html --workspace-root <WS_ROOT> --eval-dir <EVAL_DIR> \
  --infinite --rest-minutes 5 --sync-active-best-to <LIVE_UI_PATH>
```

- 连续阶段按实际尝试步数计数（含被拒候选），支持 `--rest-minutes` / `--rest-secs`、`--steps-per-stage`、`--total-max-generations`、`--max-cycles`、`--wait-for-changes`、`--sync-active-best-to` 及 `<DATA_DIR>/STOP` 急停。
- 休眠状态 `TargetLoopPhase::Resting`、`next_wake_at`、`last_wake_decision`、`last_change_fingerprint` 与 `wake_history` 均持久化在 SQLite 中，供看板实时展示。

### 执行提示预算与候选反馈

- **原始工作项与执行工作项**：完整任务规则保留在 `WorkItem.description` 与 `rules.md`（`working_rules_range`）。派发受限 bridge 时，调度器生成上限 **32 KiB** 的执行提示（优先压缩 JSON 缩进、裁剪较早已完成上下文，必需内容放不下时本地拒绝），并在 Run 记录中写入 `raw_prompt_bytes`、`execution_prompt_bytes` 和 `execution_prompt_sha256`。
- **候选与尝试反馈**：连续出现无变化或持平的被拒候选时，自动注入结构化 `CandidateFeedback` / `AttemptFeedback` 提醒，同时不破坏任何评测、晋升、暂停或预算不变量。

## 能力状态矩阵（诚实清单）

| 能力模块 | 状态 | 实际已验证范围 |
|---|---|---|
| SQLite WAL 账本、租约、预算、DAG 与单事务 CAS 指针 | **真实可用（已验证）** | 原子事务、幂等键、单事务防漂移 CAS（`atomic_commit_candidate_decision`）、崩溃恢复（`m0_acceptance`、`unattended_rsi`、`m_trust_02`） |
| Owner HMAC 签名冻结与加密 `HoldoutVault` | **真实可用（已验证）** | 独立 `vault_master.key` 签名与 `.enc.json` 加密存储、`--holdout-stdin` 管道零落盘投递（`m_trust_01`） |
| `L4B_CORE_PREFIXES` 不可变边界与只紧不松契约 | **真实可用（已验证）** | 核心控制/存储/评估目录写保护、工作区越界文件扫描、只紧不松门禁参数约束（`m_trust_02`） |
| 统一目标裁决与五类轮次中断点恢复 | **真实可用（已验证）** | 覆盖 `LockedParent` / `Dispatched` / `Evaluating` / `Post-Commit` / `Paused` 五类中断点恢复与跨任务隔离（`m1_01`–`m1_04`） |
| 实时可视化看板与通用 Presenter 角色 | **真实可用（已验证）** | 只读 WAL + SSE `/api/stream` 秒级推送验证（`dashboard_live`）及外部 `vis_dashboard_pack` 自检与保留集验证 |
| Infinite Mode（阶段-休眠-唤醒闭环） | **真实可用（已验证）** | 崩溃安全 `Resting` 阶段、休眠放锁、`Continue \| RestAgain \| Stop` 裁决、变更指纹门控与 `STOP` 秒级打断（`infinite_mode`） |
| 算子与调度器内置 DomainPack | **机制已验证（CPU / 合成回放）** | 交错 ABBA 计时、输出核验、分形状与整体 Holdout 门禁；确定性离散事件回放与可见/保留轨迹分离 |
| 自举改进（`TASK-000` / `SelfHarnessDomainPack`） | **离线真编译已验证** | 真实 `cargo build` / `cargo test`、独立评测检出、`rsi-supervisor` 二进制切换与自动回滚（`u01_r`、`u04_r`、`gen_04`） |
| 非数值量表（Rubric）与人工/代理校准 | **机制已验证（合成投票）** | 交换顺序两两聚合、分离度检验、偏置与单一类别拒收（`rubric`、`arb_05`、`arb_06`） |
| 操作系统级多用户沙箱与经审计密码库 | **尚未引入（原型边界）** | 当前为应用层边界（`PlaneIdentity`、密钥文件 ACL、Git worktree、可选 `ExternalSandbox`）及 `id.rs` 自研 Encrypt-then-MAC；OS 多用户隔离、`ed25519` 与 `chacha20poly1305` 尚未接入 |

## 安全边界与开源范围说明

本仓库包含开源的核心运行时内核、实时看板、CLI 与通用示例；私有运维部署、特定集群 Playbooks 及专有竞赛评测套件不包含在本仓库内。在将不可信智能体暴露给敏感宿主机环境前，请务必配合操作系统级容器/虚拟机隔离（`ExternalSandbox`）使用。

## 开源协议

本项目基于 [Apache License, Version 2.0](LICENSE) 开源。

---

<a id="english"></a>

# English

> **Design Intent**: Building a **task-centered, auditable, crash-safe, unattended** general-purpose Recursive Self-Improvement (RSI) runtime kernel in Rust.

- 🌐 **Interactive Project Showcase (GitHub Pages)**: https://ai-v5.github.io/LLMRSIHarness-public/

## Why LLMRSIHarness?

Most AI coding agents stop after a single turn, lack independent evaluation baselines, have no cryptographic or budget guardrails, and lose state across crashes. **LLMRSIHarness** turns autonomous recursive improvement into an engineering-grade runtime primitive where AI agents continuously improve arbitrary targets—operators, schedulers, dashboards, compute pools, and the harness itself—under strict verification gates without relying on human babysitting.

## Core Design Principles

1. **Trusted Evaluation & Authority Plane vs. Untrusted Evolution Plane**
   - Core control-plane, storage, and evaluation code is strictly guarded by `L4B_CORE_PREFIXES`, preventing evolved candidates from tampering with scoring rules or governance checks.
   - `GoalContract`, `AgentCharter`, and `PackManifest` records are cryptographically frozen with Owner HMAC-SHA256 signatures; evaluation holdouts are encrypted inside `HoldoutVault` and delivered over `--holdout-stdin` pipes to prevent plaintext leakage into candidate workspaces.
   - Candidate promotions require paired ABBA statistical verification (Mann-Whitney U + Bonferroni correction + non-regression holdout gates), rejecting no-gain churn and metric gaming.

2. **Crash-Safe One-Shot Semantics & Infinite Stage-Rest-Wake Mode**
   - SQLite WAL serves as the single authoritative state and idempotency ledger with atomic CAS pointer commits (`atomic_commit_candidate_decision`), covering 5 mid-round crash recovery points so restarts never lose context or blindly replay unknown external side effects.
   - Built-in **Infinite Mode**: after each stage, the runner releases the data lock and persists `TargetLoopPhase::Resting` for *X* minutes (interruptible via `STOP`). On wake, it re-reads authoritative SQLite state and change fingerprints to decide `Continue`, `RestAgain`, or `Stop`.

3. **Zero-Lock Real-Time Observability & Presenter Agent**
   - The dashboard server reads SQLite WAL in read-only mode without contending for `DataDirLock`, streaming second-level updates over zero-dependency HTTP/1.1 + SSE.
   - Every RSI task team can include a native `presenter` role that translates domain-specific metrics and progress into a universal `PresenterViewSpec` (`rsi.presenter.v1`) contract.

4. **Declarative Domain Packs & Pluggable Providers**
   - Plug in arbitrary domain evaluators via TOML/JSON `DeclarativeDomainPack` manifests and external execution backends via the `rsi.provider.v1` JSON-RPC stdio protocol without modifying kernel code.

## Workspace Crates

- [`crates/rsi-core`](crates/rsi-core): Domain entities (`Task`, `WorkItem`, `GoalContract`, `PackManifest`, `TargetLoopState`, `TargetRoundAuditRecord`), RFC 2104 HMAC-SHA256 / Encrypt-then-MAC helpers, `Principal` authority, `PlaneIdentity` / `authorize_plane_action` permission matrix, `L4B_CORE_PREFIXES` immutable core boundary, default-deny writable allowlists, and `RsiError`.
- [`crates/rsi-protocol`](crates/rsi-protocol): `Provider` trait (`workspace_path`, `handoff_context`), `ProviderTrustClass`, `AuthorizationGrant`, `rsi.provider.v1` JSON-RPC stdio types, and `HandoffPacket`.
- [`crates/rsi-storage`](crates/rsi-storage): Single-instance `DataDirLock`, SQLite WAL schema v2 (`pack_manifests`, `goal_contracts`, `agent_charters`, `escalations`, `target_loop_states`, and atomic CAS `atomic_commit_candidate_decision`), encrypted `HoldoutVault` (`rev_<n>.enc.json` + isolated `vault_master.key` + Owner HMAC signing/verification), and SHA-256 `BlobStore`.
- [`crates/rsi-evaluation`](crates/rsi-evaluation): `AcceptanceEngine`, `ExperimentEngine` (Mann-Whitney U + Bonferroni correction), `RubricJudgeEngine` (multi-judge swapped-order pairwise aggregation + human Cohen's kappa + delayed proxy calibration), and kernel-side checksum/delivery verifiers.
- [`crates/rsi-providers`](crates/rsi-providers): `TestDoubleProvider` / `FaultInjectingProvider`, `LocalCommandProvider`, `JsonRpcStdioProvider` (`rsi-echo-plugin`), `DshProvider` (optional external bridge adapter), and `Unverified` provider skeletons (`CodexCliProvider`, `AntigravityProvider`).
- [`crates/rsi-runtime`](crates/rsi-runtime): `RuntimeKernel`, `git_ops`, `AutonomousController`, `UpgradeSupervisor`, `DomainPack` (`OperatorDomainPack`, `SchedulerPolicyDomainPack`, `SelfHarnessDomainPack`), `DeclarativeDomainPack` (external TOML/JSON + stdin holdout pipe delivery + `PackRegistry`), `GoalCompiler` + `PortfolioAllocator`, `AgentCharterManager`, `SessionWatchdog`, `AgentToolGateway`, and `GeneralRsiEngine`.
- [`crates/rsi-dashboard`](crates/rsi-dashboard): Read-only SQLite WAL reader (`DashboardReader`), zero-dependency HTTP/1.1 + SSE server (`/`, `/tasks/<id>`, `/api/health`, `/api/overview`, `/api/tasks/<id>`, `/api/stream`), `PresenterViewSpec` (`rsi.presenter.v1`) universal renderer contract with automatic fallback synthesis, and embedded single-file UI (`assets/index.html`).
- [`crates/rsi-cli`](crates/rsi-cli): `rsi` CLI (`init`, `task`, `work`, `run`, `pack`, `holdout`, `goal-contract`, `target`, `trusted-plane`, `autonomy`, `dashboard`) and `rsi-supervisor`.

## Included Examples & Utilities

- [`examples/task000_bootstrap.toml`](examples/task000_bootstrap.toml): Synthetic bootstrap specification for `TASK-000` (harness self-development workflow).
- [`examples/vis_dashboard_pack/`](examples/vis_dashboard_pack/): External declarative evaluator pack (`pack.toml`, `eval_dashboard.py`, `holdout.json`, `selfcheck/`) verifying single-file HTML5, zero external CDN URLs, XSS-safe escaping, live HTTP/SSE push latency, and hidden holdout rendering.
- [`scripts/session_token_report.py`](scripts/session_token_report.py): Read-only local session token usage & cache-efficiency diagnostic CLI across local coding-agent logs.
- [`scripts/test-fast.ps1`](scripts/test-fast.ps1) / [`scripts/test-full.ps1`](scripts/test-full.ps1): Fast and parallel full workspace test runners (PowerShell).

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

- **Original vs. Execution Work Items**: Full task rules remain intact in `WorkItem.description` and `rules.md` (`working_rules_range`). When dispatching through a bounded bridge, the scheduler builds an execution prompt capped at **32 KiB** (removing JSON indentation, trimming older completed context first, and rejecting locally if mandatory fields do not fit) while recording `raw_prompt_bytes`, `execution_prompt_bytes`, and `execution_prompt_sha256` on the run record.
- **Candidate & Attempt Feedback**: Repeated identical/flat rejected candidates surface structured `CandidateFeedback` / `AttemptFeedback` prompts without altering evaluation, promotion, pause, or budget invariants.

## Capability Status Matrix

| Capability | Status | Scope & What Is Verified |
|---|---|---|
| Kernel SQLite WAL ledger, Leases, Budgets, DAG, CAS Pointers | **Real (Verified)** | Atomic transactions, idempotency keys, single-TX pointer/goal/harness/eval-policy/contract drift CAS (`atomic_commit_candidate_decision`), crash recovery (`m0_acceptance`, `unattended_rsi`, `m_trust_02`) |
| Keyed Owner HMAC Signatures (`PackManifest`, `GoalContract`, `AgentCharter`) & Encrypted `HoldoutVault` | **Real (Verified)** | Keyed HMAC-SHA256 (`vault_master.key` outside `state.db`), encrypted `.enc.json` holdout storage, `--holdout-stdin` pipe delivery without temp plaintext (`m_trust_01`) |
| L4b Immutable Core Boundary, Tighten-Only Contract & Workspace Diff | **Real (Verified)** | Directory-wide `L4B_CORE_PREFIXES` (`rsi-core/`, `rsi-storage/`, `rsi-evaluation/` + runtime decision/ledger/recovery/CLI control-plane files), workspace rogue-file walk, tighten-only `min_relative_gain`/`reject_if_gain_gt`/`alpha`/`samples` enforcement (`m_trust_02`) |
| Unified Target Decision (`decide_and_apply_candidate`) & 5-Point Mid-Round Crash Recovery | **Real (Verified)** | All 5 mid-round interruption points (`LockedParent`, `Dispatched` w/ `Unknown` op or already-succeeded `Run`, `Evaluating` w/o decision, post-commit missing `round_history` backfill, `Paused` awaiting Owner approval), structured `stop_reason`, cross-task isolation (`m1_01`–`m1_04`) |
| Real-Time Dashboard & Universal Presenter Agent (`crates/rsi-dashboard`) | **Real (Verified)** | Read-only WAL reader + SSE `/api/stream` push latency verified (`dashboard_live`), external `vis_dashboard_pack` self-check & holdout verification |
| Infinite Mode (`run_infinite_target_loop` / `--infinite`) | **Real (Verified)** | Crash-safe `Resting` phase, lock-releasing CLI rest, `evaluate_infinite_wake` (`Continue \| RestAgain \| Stop`), `--wait-for-changes` fingerprint gating, `STOP`-file interruptible sleep (`infinite_mode`) |
| Operator & Scheduler Domain Packs (`OperatorDomainPack`, `SchedulerPolicyDomainPack`) | **Mechanism Verified (CPU / Synthetic Replay)** | Interleaved ABBA timing, timed-output verification, per-shape + overall `min_holdout_gain` & non-regression gates; deterministic discrete-event replay with distinct visible vs. holdout traces |
| Self-Improvement (`TASK-000` / `SelfHarnessDomainPack`) | **Offline Real-Build Verified** | Real `cargo build` / `cargo test`, detached eval checkouts, `rsi-supervisor` binary switch & rollback (`u01_r`, `u04_r`, `gen_04`) |
| Non-Numeric Rubric & Human/Proxy Calibration | **Mechanism Verified (Synthetic Votes)** | Pairwise swapped-order aggregation, separation checks, swap-bias & single-class rejection (`rubric`, `arb_05`, `arb_06`) |
| OS-Level Multi-User Sandbox Isolation & Audited Crypto Crates | **Not Yet Adopted (Prototype Boundary)** | Current enforcement is application-layer (`PlaneIdentity`, key-file ACLs, git worktree isolation, optional `ExternalSandbox` wrapper) with a custom Encrypt-then-MAC construction in `crates/rsi-core/src/id.rs`; OS multi-user accounts, asymmetric `ed25519`, and audited AEAD (`chacha20poly1305`) are not yet integrated |

## Security & Scope Notice

This repository contains the open-source core runtime kernel, dashboard, CLI, and general-purpose examples. Private operational deployments, cluster-specific playbooks, and domain-proprietary benchmark harnesses are intentionally excluded.

Please note the prototype security boundary documented above: before exposing untrusted agents to sensitive host environments, pair `LLMRSIHarness` with OS-level container/VM/user isolation (`ExternalSandbox`).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
