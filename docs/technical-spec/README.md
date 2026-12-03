---
title: KubeCAP 技术规格分册导航
date: 2026-12-03
status: 当前实现（as-built）
scope: A
---

# KubeCAP 技术规格分册

本目录把 [KubeCAP 当前实现总规范](../technical-spec.md) 展开为可独立阅读、评审和维护的模块分册。总规范提供完整汇总；分册给出接口、数据结构、算法、状态机、并发与取消、资源预算、错误、安全、指标和测试细节。两者都描述当前实现，不把未来能力写成已交付能力。

## 1. 阅读与效力规则

- **先看总规范，再读职责所在分册。** 总规范确定系统范围、共同术语、全局不变量和验证口径；分册解释具体实现。
- **源码是最终事实依据。** 分册中的路径用于定位实现和测试；行为变更必须同步更新对应分册，而不是只改汇总表。
- **当前行为不等于理想目标。** 正确性缺口、弱保证和未执行验证集中进入[限制与路线图](./20-limitations-and-roadmap.md)，不得从其他章节的正常路径推断它们已经消除。
- **MUST** 表示现有代码强制的不变量或部署者必须满足的前置条件；**SHOULD** 表示当前惯常行为或强烈运维建议；**MAY** 表示真实存在的可选能力。
- **PASS 只描述明确记录的执行。** 代码审查、编译成功、另一个内核或另一个架构的成功，都不能替代目标环境的执行证据。

历史动机见[已批准设计](../superpowers/specs/2026-11-30-ebpf-capture-platform-design.md)。该文档保留为设计背景；与当前分册不一致时，不回推旧实现。

## 2. 分册目录

### 2.1 总体、资源与生命周期

| 分册 | 详细内容 | 主要读者 |
| --- | --- | --- |
| [01 总体架构与数据流](./01-architecture-and-dataflow.md) | 控制面、数据面、部署拓扑、监听器、信任边界、模块依赖、容量相互作用、完整调用链 | 架构评审、平台维护者 |
| [02 Kubernetes 资源模型](./02-kubernetes-resources.md) | CapturePolicy/CaptureSession 全字段、默认与校验、冲突、owner 解析、命名、generation 和状态投影 | Controller/API 维护者 |
| [03 抓包完整生命周期](./03-capture-lifecycle.md) | 从安装和策略到采集、换代、rollout、断连、pre-Info 停止、关停、升级和卸载 | 生命周期/可靠性维护者 |

### 2.2 Agent、双引擎与流协议

| 分册 | 详细内容 | 主要读者 |
| --- | --- | --- |
| [04 目标定位与模式选择](./04-agent-target-and-mode.md) | 容器 ID/cgroup/PID/netns、宿主 peer、模式矩阵、能力探测、受限回退和 hostNetwork 拒绝 | Agent 采集维护者 |
| [05 eBPF 采集引擎](./05-ebpf-capture-engine.md) | CO-RE 对象、C map ABI、过滤、token bucket、TC、ring、时钟、Stats、detach 和异常清理 | eBPF/内核维护者 |
| [06 libpcap 采集引擎](./06-libpcap-capture-engine.md) | nsenter/tcpdump 参数、BPF 组合、PCAP 读取、早期 Info、限速、Stats、进程取消和内核丢包 | libpcap/进程生命周期维护者 |
| [07 Agent gRPC 与 generation 仲裁](./07-agent-grpc-and-generation.md) | protobuf 合约、版本协商、start deadline、pending/active/stop、tombstone、组帧、终止交付和固定 URI mTLS | 流协议/并发维护者 |

### 2.3 Server 数据面、协议与实时链路

| 分册 | 详细内容 | 主要读者 |
| --- | --- | --- |
| [08 Ingestion 与损失核算](./08-ingestion-and-loss-accounting.md) | pump/queue/consumer、批量、持久化后发布、损失公式、Session 计数、最终 flush 和非原子边界 | Server 数据面维护者 |
| [09 协议解析与重组](./09-protocol-analysis.md) | 基础 decode、字段 offset、flow 身份、TCP range、共享预算、HTTP/DNS 配对、消息时间和 latency | 协议分析维护者 |
| [10 ClickHouse 存储](./10-clickhouse-storage.md) | 三表全字段、TTL/migration、重试、canonical 查询、游标、raw、导出快照和真实容器集成 | 存储/查询维护者 |
| [11 实时传输与缺口恢复](./11-live-delivery.md) | Hub、WebSocket、64 包 batch、generation-aware gap、压缩、重连、暂停、去重和恢复预算 | 实时链路/前端维护者 |

### 2.4 认证、API、导出与平台 TLS

| 分册 | 详细内容 | 主要读者 |
| --- | --- | --- |
| [12 认证、授权与内容安全](./12-authentication-authorization.md) | TokenReview、opaque session、SAR、脱敏、Origin/CSRF、限流、Agent 委托边界和威胁模型 | 安全/API 维护者 |
| [13 HTTP 与 WebSocket API](./13-http-api.md) | 每一路由、参数、DTO、过滤、游标、策略 JSON、探针、静态 SPA 和状态映射 | API 客户端/前端维护者 |
| [14 PCAP 导出](./14-pcap-export.md) | 单查询快照、spool、容量预留、key/link/order 校验、PCAP 编码、覆盖 header 和浏览器警告 | 证据导出维护者 |
| [15 平台 TLS 与 CA 轮换](./15-platform-tls.md) | 密钥/证书、Secret、续期、stable→trust→leaves→stable、Ready gate、失败恢复和握手验证 | 平台安全/SRE |

### 2.5 Web、部署、运维与验证

| 分册 | 详细内容 | 主要读者 |
| --- | --- | --- |
| [16 React 网页分析器](./16-web-analyzer.md) | 视图和状态、轮询、过滤、canonical map、live/recovery、详情/hex/消息、导出及异步失效 | 前端维护者 |
| [17 CLI、构建与部署](./17-cli-and-deployment.md) | 两入口、所有命令/flag、namespace、port-forward、环境变量、Chart、镜像、RBAC、NetworkPolicy 和 seccomp | CLI/发布/部署维护者 |
| [18 可观测性与运行手册](./18-observability-and-runbook.md) | 真实指标接线、审计、readiness、损失解释、常见故障诊断和安全诊断产物 | SRE/支持人员 |
| [19 验证策略与验收](./19-verification-and-acceptance.md) | 测试金字塔、CI、ClickHouse、Web、Kind、性能/overload 门槛、实测、追踪和发布证据规则 | QA/发布评审 |
| [20 已知限制与后续路线图](./20-limitations-and-roadmap.md) | 正确性、安全、语义、运维、UI、验证缺口及分优先级后续项目 | 全体评审者/项目管理者 |

## 3. 按任务选择阅读路径

### 新增或变更采集引擎

1. [目标定位与模式选择](./04-agent-target-and-mode.md)
2. 对应引擎：[eBPF](./05-ebpf-capture-engine.md) 或 [libpcap](./06-libpcap-capture-engine.md)
3. [Agent gRPC 与 generation](./07-agent-grpc-and-generation.md)
4. [完整抓包生命周期](./03-capture-lifecycle.md)
5. [验证与验收](./19-verification-and-acceptance.md)

### 变更数据写入或查询

1. [总体数据流](./01-architecture-and-dataflow.md)
2. [Ingestion 与损失核算](./08-ingestion-and-loss-accounting.md)
3. [ClickHouse 存储](./10-clickhouse-storage.md)
4. 按输出继续读 [实时链路](./11-live-delivery.md)、[HTTP API](./13-http-api.md) 或 [PCAP 导出](./14-pcap-export.md)。

### 变更认证或敏感字段

1. [认证授权](./12-authentication-authorization.md)
2. [HTTP API](./13-http-api.md)
3. 涉及的输出：[实时链路](./11-live-delivery.md)、[PCAP 导出](./14-pcap-export.md)、[Web 分析器](./16-web-analyzer.md)
4. 重新核对审计、指标、日志及前端缓存不得含 token、私钥或受限 payload。

### 排查生产故障

1. 从[可观测性与运行手册](./18-observability-and-runbook.md)定位层次。
2. 按故障进入[生命周期](./03-capture-lifecycle.md)、[Agent 流协议](./07-agent-grpc-and-generation.md)、[存储](./10-clickhouse-storage.md)或[TLS](./15-platform-tls.md)。
3. 查看[限制与路线图](./20-limitations-and-roadmap.md)，区分已知行为和新缺陷。

### 评审发布是否完成

1. [验证策略与验收](./19-verification-and-acceptance.md)
2. [限制与路线图](./20-limitations-and-roadmap.md)
3. [总规范的完成定义](../technical-spec.md#12-验收完成定义升级扩展未来范围与参考)

## 4. 跨分册共同不变量

以下规则不是某一模块的局部约定：

1. 包身份为 `(sessionID,generation,sequence)`；应用消息身份为 `(sessionID,generation,flowID,messageSequence)`。
2. 新 Pod UID 产生新 Session；同 Pod 的配置变化或重连复用 Session 并推进 generation。
3. 同一 Session 的 predecessor 未完成 Agent engine/RPC 清理前，successor 不得启动。
4. 已产生事件的 eBPF 运行期错误不得另起 libpcap 流；只有严格限定的 auto 前置能力错误允许回退。
5. ClickHouse `WriteBatch` 成功后才发布 live；未成功确认的输入必须进入显式损失分类。
6. 所有队列、重组、登录/授权、实时订阅和导出资源必须有界；无法判定的 Agent 终端交付以粘滞 `transportLossUnknown` 表示。
7. 所有流量读取按 namespace 服务端授权；live 始终脱敏，完整历史详情/raw/导出由 `viewpayload` 控制。
8. PCAP 只有在完整快照已 spool、验证并准备好后才提交成功；缺失和截断必须在 header/UI 明示。
9. 不修改业务 workload，不在业务容器中运行工具，不通过 shell 执行过滤器，不加载用户提交的 BPF 对象，不拼接用户 SQL。
10. 未实际执行的内核、架构、Wireshark 或其他支持项必须保持 **NOT VERIFIED**。

详细证明、公式和失败例外分别见 [03](./03-capture-lifecycle.md)、[07](./07-agent-grpc-and-generation.md)、[08](./08-ingestion-and-loss-accounting.md)、[11](./11-live-delivery.md)、[12](./12-authentication-authorization.md) 和 [14](./14-pcap-export.md)。

## 5. 当前证据总览

| 证据 | 当前状态与边界 |
| --- | --- |
| 产品审查 | `7a69170` 的独立最终审查为 READY；此后新增 CI/readiness、文档和测试同步修正，不把该审查扩展为全平台支持证明。 |
| GitHub CI | [run 46926038596](https://github.com/kubenetworks/kubecap/actions/runs/46926038596) 在 `3d9b72e` SUCCESS：Go unit/race/vet、ClickHouse integration、Web unit/build/Playwright、三节点 Kind functional/security 全部成功。 |
| 独立性能运行 | 最终 acceptance/overload 在 arm64 Linux 6.8 Kind 通过；精确数值和门槛见[验证与验收](./19-verification-and-acceptance.md)。这些不是每次 CI 都运行的 job。 |
| 内核支持矩阵 | Linux 5.8/5.15/6.1/6.6 × amd64/arm64 的八行均 NOT VERIFIED。 |
| Wireshark | GUI/CLI 未执行；现有 PCAP 兼容性证据是 tcpdump 实际读取。 |
| 真实运维路径 | 真实集群 uninstall 和真实 CA rotation 仍 NOT VERIFIED。 |
| 可选 Web fixture | `web/src/api.test.mjs` 仍是已披露的 RED fixture；不能据此宣称所有 Web 测试脚本通过。 |

## 6. 文档维护规则

每次行为变更必须完成以下闭环：

1. 更新实现和覆盖正常、失败、取消、并发路径的测试。
2. 更新直接受影响的模块分册，而不是只改总规范。
3. 若字段、默认值、限制、身份、顺序、状态或损失语义变化，同步搜索并修订其他分册和总规范。
4. 若变更验证证据，记录精确提交、命令、环境、原始非敏感结果和未执行项；历史运行不得覆盖最新运行。
5. 若新增限制或发现文档与源码不一致，登记到[限制与路线图](./20-limitations-and-roadmap.md)，不得只在实现注释中隐藏。
6. 检查相对链接、源码路径、占位符和 `git diff --check`；文档 CI 成功不能证明运行时行为变化本身正确。
7. 涉及 B/C/D、Server 多副本、更多协议或新权限模型时，先建立独立设计，不在本分册中隐式扩展 A 的范围。
