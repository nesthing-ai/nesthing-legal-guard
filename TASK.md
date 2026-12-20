# nesthing-legal-guard 演进路线图 (TASK.md)

## 核心约束
- 保持核心内核零外部依赖（Zero-Dependency）、毫秒级响应、Fail-Closed（异常阻断不放行明文）。
- 严格执行单任务短会话：每次只完成 1 个子任务，仅 `@` 涉及文件，禁止全库盲扫。
- 兼容现有调用方：优先扩展现有 `@src/types.ts` 并保留 `@src/redact.ts` 对外兼容门面（Facade），避免破坏 `hitl-gate.ts` 与 `receipt.ts`。

---

## Phase 1: PoC-Ready（拿下 SI / n8n 工作室 / EPAM 测试门票）

> **Phase 1 实测基线数据（`benchmarks/RESULTS.md`）**：Precision `100.0%`、Recall `93.5%`、Adversarial FPR `0.0%`、P99 延迟 `0.880ms`、RSS 内存 `60.8MB`（对比 Presidio 默认配置：Precision `27.1%`、FPR `75.0%`、P99 `604.573ms`）。

### [x] Task 1.1: 现状盘点与接口解耦（只读评估 -> 类型定义）
- 目标文件：`@src/types.ts`, `@src/redact.ts`, `@src/receipt.ts`, `@src/hitl-gate.ts`, `@src/packs/`
- 交付物：
  1. 在现有 `@src/types.ts` 基础上定义/对齐 `RecognizerResult { entity_type, start, end, score, source }` 与 `Operator` 接口。
  2. 明确 `@src/redact.ts` 兼容层方案，确保不破坏现有 `hitl-gate.ts` 与测试调用。

### [x] Task 1.2: Context Enhancer + 新马校验位内核
- 交付物：
  1. 实现零依赖 TypeScript `ContextEnhancer`（小写归一化 + 中英混排字符/词窗口匹配，命中词表动态提权如 `0.4 -> 0.85`）。
  2. 补齐并单测新加坡 NRIC/FIN、UEN、马来西亚 MyKad 及 Luhn 校验位规则。

### [x] Task 1.3: 可插拔 Vault + HTTP/DIAL 适配器
- 交付物：
  1. 抽象 `VaultStoreAdapter`（默认内存实现，预留 Redis / 无状态加密 Token 接口及流式缓冲位）。
  2. 封装轻量 Docker HTTP/REST 拦截器（使用 `node:http` 或独立 `adapter/` 目录以保持主包零依赖；含 `/health`、超时与 Fail-Closed 兜底），兼容 EPAM AI DIAL Interceptor 钩子与 `n8n` 调用。

### [x] Task 1.4: 公开可复现 Benchmark（对比 Presidio 默认配置）
- 交付物：
  1. 构建 50–100 条新马中英混排法律/财务测试集（含至少 30% 易混淆发票号/案号等对抗性干扰项）。
  2. 输出可复现脚本及对比表：Precision / Recall / 误报率 / P99 延迟 / 内存占用。

### [x] Task 1.5: 2026-12-20 完整 Phase 1 功能入库与叙事纠偏（commit `0ee968e`）
- 交付物：
  1. 推送 `src/packs/`（`sg-my`、`us-uk`）、`src/receipt.ts`、`src/hitl-gate.ts` 与 32 项单元测试（含 `redteam.test.ts`、`receipt-and-gate.test.ts`、`us-uk.test.ts`）至 `origin/main`。
  2. README 补充严谨基线说明（Presidio 已内置 `SG_NRIC_FIN` 与 `SG_UEN`，原生缺失 `MyKad`），并将核心壁垒聚焦于 **0.880ms 零依赖本地网关 + SHA-256/HMAC 审计回执 + Fail-Closed HITL 门禁**。

---

## Phase 2: Production-Ready（跨过受监管企业正式采购门槛）
- [ ] **Task 2.1:** SSE 流式响应（Streaming）滑动窗口状态机，解决 `[PLACEHOLDER]` 跨 Chunk 截断还原问题。
- [ ] **Task 2.2:** 可选轻量 ONNX NER `Analyzer` 插件（按需挂载，兜底人名/公司名/非标准地址）。
- [ ] **Task 2.3:** 基于 `@src/receipt.ts` 扩展标准化合规审计报表导出（DPIA / 新马 PDPA 证据摘要）。
