# Architecture Decisions (DECISIONS.md)

## Phase 1

1. **阈值分级**
   - SG NRIC/FIN、SG UEN、MY MyKad 严格校验位默认 `baseScore=0.65`，银行卡 Luhn 保持 `0.4`（需命中上下文词表提权至 `0.85` 防误伤）。

2. **流式安全边界**
   - Phase 1 HTTP/DIAL 适配器对 `stream=true` 显式返回 `400`（Fail-Closed），跨 Chunk 滑动窗口还原留待 Phase 2（Task 2.1）。

3. **评测基线规范**
   - 对比测试以微软 Presidio 默认英文镜像（Default English Analyzer）作为企业开箱即用对照组。
