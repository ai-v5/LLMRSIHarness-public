# LLMRSIHarness

> **设计初衷 / Design Intent**: 构建一个**以任务为中心、可审计、可崩溃恢复、不靠人类兜底**的通用递归自我改进（Recursive Self-Improvement, RSI）运行时内核。  
> Building a **task-centered, auditable, crash-safe, unattended** general-purpose Recursive Self-Improvement (RSI) runtime kernel.

---

## 为什么做这个项目 / Why LLMRSIHarness?

现有的多数 AI Coding Agent 只是“一次性对话工具”：跑完一轮就停、没有独立验证基准、缺乏预算与权限边界、崩溃后状态丢失，也很难让 AI 团队安全地持续优化系统自身或底层算子/调度器。

**LLMRSIHarness** 的初衷，是把“让 AI 自主递归改进任意目标”变成一个**工程化、可验证、可长期无人值守运行**的系统级原语：

Most AI coding agents stop after a single turn, lack independent evaluation baselines, have no cryptographic/budget guardrails, and lose state across crashes. **LLMRSIHarness** turns autonomous recursive improvement into an engineering-grade runtime where AI agents continuously improve arbitrary targets—operators, schedulers, dashboards, compute pools, and the harness itself—under strict verification gates.

---

## 核心设计原则 / Core Design Principles

1. **可信评估与权限面分离（Trusted Evaluation & Authority Plane vs. Untrusted Evolution Plane）**
   - 核心控制面与评估/账本逻辑通过 L4B_CORE_PREFIXES 强制隔离保护，禁止候选版本暗中修改评测规则。
   - 目标契约（GoalContract）与外部评测包（PackManifest）使用 Owner HMAC-SHA256 签名冻结；测试 Holdout 加密存储并在评测时通过 stdin 管道投递，防止泄露到候选工作区。
   - 所有晋升必须通过配对 ABBA 统计检验（Mann-Whitney U + Bonferroni 校正 + Holdout 不退化约束），拒绝“无增益自举”与虚假指标刷分。

2. **一次一密防重放、崩溃恢复与无限阶段休眠模式（Crash-Safe One-Shot & Infinite Stage-Rest-Wake Mode）**
   - SQLite WAL 承载唯一权威状态与幂等操作账本，支持五类轮次中断点自动恢复，确保重启不丢失上下文、不重复误派单。
   - 内置 **Infinite Mode**：每个阶段完成后自动进入可持久化、可被 STOP 信号秒级打断的休眠期（Resting，休息 *X* 分钟）；到期唤醒后重新读取最新数据库状态，理性裁决是 **继续下一阶段（Continue）**、**等待条件解除后继续休息（RestAgain）**，还是 **终止（Stop）**。

3. **通用任务可视化与 presenter 智能体角色（Universal Real-Time Observability & Presenter Agent）**
   - 看板服务端以只读 WAL 模式运行，不争抢内核锁，通过 HTTP + SSE 提供秒级更新。
   - 每个 RSI 任务团队原生配备 presenter 角色，将任意领域的专业指标与工作进展翻译为统一的 PresenterViewSpec（rsi.presenter.v1），让人类始终直观掌握智能体协作关系、实验曲线与资源消耗。

4. **共享异构算力作为一等 RSI 任务（Accelerator Pools as Evolvable RSI Targets）**
   - 将多卡算力池（例如 8 卡 NPU 节点）的探测、租约锁定、防双花与拓扑感知调度本身也纳入 RSI 任务闭环，让系统能够自主演进出更低排队延迟、更高亲和性与防碎片的调度策略，快速服务上游高需求任务。

---

## 仓库说明 / Repository Notice

本仓库（LLMRSIHarness-public）用于公开阐述项目的**设计初衷、架构原则与演进方向**。  
核心实现与内部运行环境当前在私有仓库 LLMRSIHarness 中持续迭代。

This public repository documents the **design intent and architectural principles** of LLMRSIHarness. Core implementation and active runtime harnesses reside in the private LLMRSIHarness repository.