---
title: KubeCAP Kubernetes 资源合同
date: 2026-12-03
status: 当前实现（as-built）
scope: CapturePolicy/CaptureSession 的全部字段、默认值、OpenAPI 与 Server 校验差异、身份与冲突、owner 解析、Session 创建和接管、状态投影及 capture generation 持久化
source_baseline: f8d7130aa06992aaac88fc354b26e165d039bf8f；其后 3d9b72e 仅调整一个测试等待条件
---

# 1. 目的、范围与边界

本分册以 Go API 类型、Chart 中生成的 CRD 和当前 controller/Server 源码为准，定义两个 namespaced 资源的实际合同。它回答“对象可以怎样写入”“Controller 如何把 Policy 映射为 Pod Session”“一个字段变化何时推进代次”“状态数字代表什么”。

- 组件部署、数据面键和资源容量的全局关系见[《总体架构与数据流》](./01-architecture-and-dataflow.md)。
- 等待、rollover、重连、删除和停止的逐步顺序见[《采集生命周期》](./03-capture-lifecycle.md)。
- API 授权矩阵、完整运行限制和验证证据见[总技术规格](../technical-spec.md)。

**非目标**：当前没有 admission webhook、多版本转换、Server 多副本协调、Session owner-based GC、Session `lastStatsTime` 或独立的 `observedGeneration` 顶层字段。CRD OpenAPI 不是 Server 全部业务校验的替代品。

# 2. 资源共同形状

| 属性 | CapturePolicy | CaptureSession |
| --- | --- | --- |
| API | `kubecap.io/v1alpha1` | `kubecap.io/v1alpha1` |
| kind / list kind | CapturePolicy / CapturePolicyList | CaptureSession / CaptureSessionList |
| plural / singular | capturepolicies / capturepolicy | capturesessions / capturesession |
| short name | `kcap` | `kcs` |
| scope | Namespaced | Namespaced |
| served/storage | true / true | true / true |
| status 子资源 | 有 | 有 |
| 顶层必需 | `spec` | `spec` |
| 顶层其他字段 | 内联 `apiVersion/kind`、标准 `metadata`、`status` | 同左 |

List 类型使用标准 `metadata` 和必需 `items[]`。两种资源都只有 `v1alpha1` 一个 served/storage version；没有版本转换配置。

标准 `metav1.Condition` 的字段在两个 status 中相同：`type`、`status=True|False|Unknown`、`reason`、`message`、`lastTransitionTime` 必填，`observedGeneration` 可选。OpenAPI 还约束 reason 非空和格式、message 最大 32768、type 最大 316、observedGeneration>=0。Controller 只分别写 Policy 的 `Conflict` 与 Session 的 `Ready` 类型。

# 3. CapturePolicy 全部字段

## 3.1 spec 字段、Go 默认与 OpenAPI 约束

| JSON 字段 | Go 类型 | 默认规则 | CRD OpenAPI/CEL | Server/运行时补充规则 |
| --- | --- | --- | --- | --- |
| `workloadRef` | WorkloadRef | 无；spec 内唯一必需字段 | required；update CEL `self.workloadRef == oldSelf.workloadRef` | kind/name 共同确定同 namespace 目标；Server 要求 name 非空。 |
| `workloadRef.kind` | string | 无 | required；enum `Deployment,StatefulSet` | 同左；不支持其他 kind。 |
| `workloadRef.name` | string | 无 | required；无 minLength | Server 拒绝空字符串；不预先 GET 目标 workload。 |
| `captureMode` | string | Go 空串 -> `auto` | default auto；enum `auto,ebpf,libpcap` | 选择引擎；裸 Agent RPC 不做该默认。 |
| `interface` | string | Go 空串 -> `any` | default any | 非 any 只能 libpcap；无接口名语法预检。 |
| `filter` | FilterSpec | 零值 | object | 组间 AND、组内 OR、空列表不限制。 |
| `filter.protocols[]` | []string | nil/空 | maxItems=16；item 仅 string | 大小写不敏感接受 `tcp,udp,icmp,icmp6`。 |
| `filter.sourceCIDRs[]` | []string | nil/空 | maxItems=16 | `netip.ParsePrefix`；源地址列表内 OR。 |
| `filter.destinationCIDRs[]` | []string | nil/空 | maxItems=16 | 同上，作用于目的地址。 |
| `filter.sourcePorts[]` | []PortRange | nil/空 | maxItems=16 | 源端口闭区间。 |
| `filter.destinationPorts[]` | []PortRange | nil/空 | maxItems=16 | 目的端口闭区间。 |
| `PortRange.first` | uint16 | 无 | required；integer，无 minimum/relationship | 1..65535 且 first<=last；RPC proto 转换另防 uint32->uint16 截断。 |
| `PortRange.last` | uint16 | 无 | required；integer | 1..65535 且不得小于 first。 |
| `bpfFilter` | string | 空串 | string；无语法/长度约束 | 非空只能 libpcap；语法交给 tcpdump，Server 不预编译。 |
| `snapLen` | *int | nil -> 指针 2048；显式 0 保留 | default 2048；CEL `self==0 || self>=64`；无 uint32 上限 | 0 或 64..MaxUint32；0 表示完整包；eBPF 只允许 64..2048。 |
| `storeRaw` | *bool | nil -> 指针 true；显式 false 保留 | default true | 只控制 raw 持久化，不控制 Agent 是否抓包；仍参与配置 hash。 |
| `maxPacketsPerSecond` | uint64 | Go 0 -> 1000 | default 1000、minimum 1、int64 | 运行请求必须非零，无最大值；0 不是 unlimited。 |
| `maxBytesPerSecond` | uint64 | Go 0 -> 1048576 | default 1048576、minimum 1、int64 | 同上；字节成本按原始线长。 |

`CapturePolicySpec.ApplyDefaults` 是幂等的指针/零值补齐函数。OpenAPI default 处理省略字段，Go default 还在 Server/Controller 转换前补齐零值；因此必须区分：

- 直接 Kubernetes 写 `captureMode:""` 会被 enum 拒绝，而 Server JSON 先经 Go 默认把它变为 auto。
- 直接 Kubernetes 写 `interface:""` 不会因“有 default”自动变成 any；Server/Controller 的 Go 默认会把空串转为 any。
- `snapLen:0`、`storeRaw:false` 是有意义的显式值，不可被默认覆盖。
- rate 的 0 在 Go 路径被解释为未设置并使用有限默认；CRD 本身则以 minimum=1 拒绝直接写入的 0。

## 3.2 status 字段

`CapturePolicyStatus` 只有 `conditions[]`，没有选中 workload、Session 数量或计数等额外字段。

| condition | status | reason | message/observedGeneration |
| --- | --- | --- | --- |
| 被选中最老策略 | False | `WorkloadSelected` | `This is the oldest policy for the workload`；observedGeneration=该 Policy 的 `metadata.generation`。 |
| 同 workload 的冲突策略 | True | `WorkloadConflict` | `Older CapturePolicy %q owns this workload`；observedGeneration 同上。 |

内容完全未变时跳过 status write；否则直接 `Status().Update`，错误返回本次 reconcile。这里没有函数内 `RetryOnConflict`。

# 4. OpenAPI、Server API 与运行时的分层校验

## 4.1 Server 写入路径

| 路径 | 当前顺序和重要行为 |
| --- | --- |
| POST `/api/v1/policies` | session -> Origin+CSRF -> 严格 JSON -> namespace 合并 -> `pods/capture` SAR -> 名称 -> defaults/spec -> K8s Create。 |
| PUT `/api/v1/policies/{name}` | session -> Origin+CSRF -> `pods/capture` SAR -> path 名称 -> 严格 JSON -> Get 原对象 -> 仅替换 spec -> defaults -> workloadRef 守卫/spec -> Update。 |
| DELETE `/api/v1/policies/{name}` | session -> Origin+CSRF -> SAR -> 名称 -> Delete。 |

- body 最大 1 MiB，以 `DisallowUnknownFields` 解码一个 JSON 值并拒绝尾随第二个值；正常 DTO 是只有 `metadata/spec` 的对象。Go decoder 也接受顶层 `null`，随后进入路由的 namespace/name/spec 校验，而不是以 `invalid policy JSON` 拒绝。
- Create 最终只持久化 `metadata.name/namespace` 和 spec；客户端 labels、annotations 等其他 metadata 被丢弃。
- Update 保留原对象 metadata/resourceVersion 等，只替换 spec；body 不改名或迁 namespace。
- **仅 POST** 合并 query/body namespace，二者同时非空且不同为 400。PUT 和 DELETE 从 query 选择 namespace；PUT 忽略 body metadata 对对象身份的影响并只替换 spec，body/query namespace 不同不是 PUT 校验规则，也不能借此改名或迁移对象。名必须是 DNS1123 subdomain，namespace 是 DNS1123 label。
- Kubernetes NotFound=404，AlreadyExists/Conflict=409，Invalid/BadRequest=400，其余=503；只有成功 create/update/delete 写 policy audit。
- Server 不因 spec 合法就确认 Deployment/StatefulSet 存在，也不探测具体节点真实引擎能力。策略预检假设 eBPF/libpcap 都可用，以发现配置组合错误。

## 4.2 直接 Kubernetes 写与 Server 写的差异

| 校验 | CRD 直接写 | Server API |
| --- | --- | --- |
| kind enum、五列表 maxItems、snapLen CEL、rate minimum | 有 | 经同一 K8s Create/Update 仍有 |
| workloadRef 不可变 | CEL | CEL + Go `ValidateCapturePolicyUpdate` |
| workload name 非空 | 无 | 有 |
| 协议允许值、CIDR 可解析 | 无 | 有 |
| first/last 非零与顺序 | 无 | 有；Go uint16/JSON 也限制表示范围 |
| raw BPF 与模式组合 | 无 | 有 |
| snapLen<=MaxUint32 | 无 | 有 |
| 1 MiB 严格 JSON、DNS 名称 | 不属于该 HTTP 层 | 有；K8s 自身仍有资源命名约束 |
| tcpdump BPF 语法 | 无 | 也无；延迟到 Agent |

直接 K8s 写可绕过 Server 的协议/CIDR/端口关系/模式组合/snapLen 上限检查。能进入 Controller 的无效配置通常在 Session reconcile 变成 `Failed/InvalidConfiguration`，而不是创建 Policy 时同步报错。当前没有 webhook 把 Server 校验复用到所有直接写路径。

## 4.3 运行时模式矩阵

先执行通用请求校验，再定义：

```text
libpcapOnly = bpfFilter != "" || snapLen == 0 || snapLen > 2048 || interface != "any"
```

| 请求 | 结果 |
| --- | --- |
| 显式 ebpf + libpcapOnly | 拒绝：`requested options require libpcap`。 |
| 显式 libpcap，或 auto + libpcapOnly | 选择 libpcap；真实节点无能力时失败。 |
| 显式 ebpf 且选项兼容 | 选择 eBPF；真实节点无能力时失败。 |
| auto 且选项兼容 | 优先 eBPF；无能力时 libpcap。 |
| 两者不可用 | `no capture engine is available`。 |

结构化过滤语义是五个维度之间 AND、同维度项之间 OR。raw 与 structured 在 libpcap 中组合为 `(raw) and (structured)`；eBPF 不接受 raw BPF。`captureconfig.RequestFromPolicySpec` 要求 SnapLen/StoreRaw 指针已经默认化，否则返回 `policy defaults were not applied`；运行身份 SessionID/generation/container 由 Controller 后补。

# 5. 身份、冲突选择与 owner 解析

## 5.1 最老策略独占

对同一 namespace、完全相同的 `WorkloadRef{Kind,Name}` 且未删除的 Policy：

```text
sort by creationTimestamp ASC, then metadata.name ASC
owner = first
```

- 只有 owner 执行 Pod/Session 创建循环；其他策略只显示 Conflict=True。
- 删除中的 Policy 不参与 oldest；删除最老者后，Policy watch fan-out 将同 workload 的剩余策略入队，次老者接管。
- 请求对应 Policy 已不存在时，该 NotFound 分支直接返回；接管来自 watch fan-out，不是该分支主动扫描。
- `reconcileConflicts` 会刷新本次 namespace list 中各 Policy 的 Conflict 条件； oldest 计算忽略删除中对象。

## 5.2 Pod controlling owner 解析

| Pod controlling owner | 结果 |
| --- | --- |
| StatefulSet | 直接得到 `{Kind:StatefulSet,Name:owner.Name}`。 |
| ReplicaSet | 读取同 namespace ReplicaSet，再要求其 controlling owner 是 Deployment。 |
| 无 controller、其他 kind、ReplicaSet 读取失败、无 Deployment controller | 跳过该 Pod。 |

Policy 循环另跳过 `deletionTimestamp!=nil`、UID 为空、`spec.nodeName` 为空的 Pod。此阶段不要求 Pod phase Running，也不要求容器 Running；已调度但尚未就绪的 Pod可先得到 Session，再由 Session controller 等待。

当前没有持续独立检查“现存 Pod owner 是否仍等于 Session 当前 Policy 的 workloadRef”。`WorkloadMismatch` 虽在终态识别器白名单中，但没有产生该 reason 的代码分支。

# 6. CaptureSession 全部字段与对象生命周期

## 6.1 spec

| 字段 | 类型/OpenAPI | 来源与身份语义 |
| --- | --- | --- |
| `policyRef` | string，required，无 minLength | 当前拥有该 Pod Session 的 Policy 名；有意允许接管时修改。 |
| `podUID` | string，required，无 minLength | 创建时固化目标 Pod UID；新 UID 必须新 Session/SessionID。 |
| `podName` | string，required，无 minLength | 用于按 namespace/name 读取当前 Pod；同名替换由 UID 检测。 |
| `nodeName` | string，required，无 minLength | 创建时固化节点；Session reconcile 要求当前 Pod node 相同。 |

CRD 没有 spec CEL immutability。UID/node 的不可变语义由 reconciler 检测；policyRef 必须可改以支持 handoff。直接修改这些字段不是受支持的重新定位 API。

## 6.2 status

| 字段 | 类型 | 当前含义 |
| --- | --- | --- |
| `phase` | string | 实际使用 `Pending,Running,Degraded,Completed,Failed`；OpenAPI 无 enum。 |
| `sessionID` | string | 一个 Pod 抓包生命周期的随机 UUID；跨 generation 稳定，跨 Pod UID 不复用；OpenAPI 无 UUID format。 |
| `agentName` | string | 最近选择的 Agent；只有非空新值才覆盖旧值。 |
| `captureMode` | string | 可信首 Info 的实际 `ebpf/libpcap`，不是请求中的 auto；OpenAPI 无 enum。 |
| `fallbackReason` | string | auto 前置 capability 回退原因；只有收到 Info 才更新。 |
| `generation` | uint64 | 已完成 status persistence 的 capture generation；不是 metadata.generation。 |
| `received` | uint64 | 跨代定期投影，公式见第 9 章。 |
| `written` | uint64 | 跨代 `WriteBatch` 整体成功确认的包数。 |
| `dropped` | uint64 | Agent 已知 loss 与 Ingester loss 的跨代合计。 |
| `transportLossUnknown` | bool | 末端 transport 无法判定的粘滞位；一旦 true，不因重连/Running/新代清零。 |
| `conditions[]` | []Condition | 当前写 `Ready`；Ready=True 当且仅当 phase=Running，其余均 False。 |

没有 `lastStatsTime`。旧 mode/fallback 可以在后续 Pending/Degraded 保留，不能据此认为当前流已经成功启动。CRD 对 phase/mode 无 enum，对 generation/count 无 minimum；Go uint64 提供非负类型语义，但生成 OpenAPI 只显示 integer/int64。

# 7. Session 创建、命名、labels 与无 owner GC

## 7.1 每 Pod UID 一个 Session

新对象写入：

```text
metadata.name      = captureSessionName(policyName, podUID)
metadata.namespace = pod.namespace
metadata.labels    = kubecap.io/policy=<policy>, kubecap.io/pod-uid=<podUID>
spec               = policyRef, podUID, podName, nodeName
status.sessionID   = 随机 UUID（缺失时）
status.phase       = Pending
Ready              = False / SessionPending / Waiting for a same-node Ready Agent
```

Policy controller 先 Create；AlreadyExists 时重新 GET 后初始化。初始化只在 `sessionID` 或 `phase` 至少一个为空时执行；`Status().Update` 是直接调用，没有该函数内 conflict retry。

## 7.2 精确命名算法

```text
name = lowercase(policyName + "-" + podUID)
name = 将每个非 [a-z0-9-] 字符替换为 "-"
name = trim(name, "-")
若 name 非空且长度 <= 253：直接返回

digest = SHA-256(policyName + "/" + podUID) 的前 16 个小写 hex
若 name 长度 > 220：先截到 220 字节并 trim 末端 "-"
若 name 为空：基底改为 "capture"
返回 base + "-" + digest
```

长名最终不超过 237 字节。正常名称可读，hash 后缀为超长/空规范化结果提供稳定区分；不要从对象名反推 UUID 身份，权威身份在 spec.podUID/status.sessionID。

## 7.3 接管与清理所有权

- 已存在 Session 以 PodUID 查找；新选中 Policy 不同则只改 `spec.policyRef` 和 `kubecap.io/policy` label。
- 接管保留 Session 对象名、status.sessionID、历史计数和既有 capture generation 基础。
- 所有既有 `ownerReferences` 都会被清空；新 Session 也不写 Policy controller ownerReference。
- 因而 Policy/Pod 删除不会靠 Kubernetes GC 删除 Session CR。Controller 负责停止 run 和写 Completed/Pending；对象保留供历史查询。
- Create 的名称 AlreadyExists 只是重新 GET/初始化，不是另造名字；真正的 Pod 身份由后续 UID/node 检查保证。

# 8. 配置 hash 与 capture generation 持久化

## 8.1 hash 的输入和注释

```text
H = lowercaseHex(SHA-256(JSON.Marshal(完整 ApplyDefaults 后的 CapturePolicySpec)))
```

`defaultedPolicySpec` 深拷贝五个 filter slice，避免修改调用方。显式默认值与省略默认值 hash 相同；显式 snapLen=0/storeRaw=false 与默认配置不同。`storeRaw` 虽不下发 Agent，仍属于 H，所以切换它会 rollover。

Session annotations：

| key | 含义 |
| --- | --- |
| `kubecap.io/config-hash` | 当前配置 hash 意图。 |
| `kubecap.io/config-generation` | 已写入 metadata 的 generation 意图，用于修复 status 写失败。 |

`status.generation` 表示已持久化到 status 的代次；annotation 与 status 有意分离，不能把二者当成同一个原子字段。

## 8.2 精确目标代次公式

令：

```text
P = status.generation
R = annotation config-generation 可 ParseUint 且 R > P 时的值；否则视为不存在
reconnect = 当前是否因既有流结束而重连
```

目标 G：

```text
hash 改变：                 G = R（存在时），否则 P+1
hash 不变且 reconnect：      G = R（存在时），否则 P+1
hash 不变且非 reconnect：    G = R（存在时），否则 P
初始正常状态 P=0、hash annotation 空：G=1
```

只要旧 hash、annotation 的十进制 G 或 status.generation 与目标不一致，就需要修复写入。关键顺序为：

1. 旧 run 若存在，先完整停止并保留 finalized counters。
2. `planGeneration` 在内存写 annotation/status 目标；若 SessionID 仍为空也在这里补 UUID。
3. ordinary `Update` 先持久化 hash 和 config-generation。
4. 恢复之前保存的 desiredStatus，再 `Status().Update` 持久化 G 和 pending counters。
5. 两步都成功后才允许构造/调用 Agent Capture。

若 metadata 成功而 status 失败，下一次看到 R>P 会复用 R；即使等待期间 hash 又变，也先修复已宣布意图，不额外跳代。`prepareSessionGeneration` 的两次写都没有函数内 RetryOnConflict，错误向调用者传播；外层 reconcile/run 负责后续处理。

`observedGeneration` 出现在 Condition 中，等于 Kubernetes `metadata.generation`；它不是 H、config-generation 或 status.generation 的别名。

# 9. 状态投影与计数公式

## 9.1 Ingester 每代观测

```text
I.Dropped   = I.QueueDropped + I.Abandoned + I.WriteDropped
I.Received  = 从 Agent packets input 实际取出的包数（含之后 queue/write loss）
I.Persisted = WriteBatch 整体成功后增加的 packet 数
I.Published = WriteBatch 成功并调用 Hub.PublishBatch 后的 packet 数
```

稳定且无未决写时，Ingester 自身满足 `I.Received = I.Persisted + I.Dropped`；成功路径 `I.Published=I.Persisted`。三表非原子，因此 Persisted 是逻辑确认口径，不是失败时绝无部分行的证明。

## 9.2 Controller 跨代投影

当前代有最近 Agent Stats `A` 且 `hasAgentStats=true` 时：

```text
agentDropped    = A.RateDropped + A.RingBufferDropped + A.QueueDropped
currentReceived = I.Received + agentDropped
若 A.Received > currentReceived：currentReceived = A.Received
currentWritten  = I.Persisted
currentDropped  = I.Dropped + agentDropped
```

无 Agent Stats 时 agentDropped=0、currentReceived=I.Received。跨代：

```text
status.received = finalized.received + currentReceived
status.written  = finalized.written  + currentWritten
status.dropped  = finalized.dropped  + currentDropped
status.transportLossUnknown = 历史值 OR 当前 run.unknownLoss
```

- `PacketRateDropped/ByteRateDropped` 是 RateDropped 的细分，不重复相加；Agent `Sent` 不进入 Session 公式。
- 新代开始清 Agent Stats；代结束先把当前 snapshot 合入 finalized totals，再清当前代句柄。
- active counters 主要在 Agent Stats、phase 变化和显式 Reconcile 时写 status，不是每写一批都同步。
- A.Received 的 max 规则意味着 Controller 层不保证 `Received=Written+Dropped`；差额用于暴露无法细分的传输/时序差。
- eBPF/libpcap 的 Received 和 RingBufferDropped 观测点不同，不能用 `Received-Sent` 推导全网卡丢包。

## 9.3 status 写与 pending counters

- `setSessionStatus` 和 `updateActiveStatus` 使用 `retry.RetryOnConflict`，每次重新 GET 后写 status。
- 停止 run 后把 snapshot 放 pending map；后续 generation/status 写把 pending counters 合并，避免旧状态覆盖 finalized totals。
- phase=Completed/Failed 成功写 status 后清 pending；Running 或其他状态不清 unknown。
- `agentName` 仅非空更新；mode/fallback 仅随 Info 更新；Ready 的 observedGeneration 是当前对象 metadata.generation。
- 初始化、Policy Conflict 和 generation 两阶段写不是全部使用 RetryOnConflict；不能宣称“所有 status 写都有冲突重试”。

# 10. 具体 YAML 示例

## 10.1 最小 Policy

```yaml
apiVersion: kubecap.io/v1alpha1
kind: CapturePolicy
metadata:
  name: web-observe
  namespace: shop
spec:
  workloadRef:
    kind: Deployment
    name: web
```

默认结果为 captureMode=auto、interface=any、snapLen=2048、storeRaw=true、1000 packets/s、1048576 bytes/s，过滤器为空。默认不表示 unlimited，也不保证节点一定支持 eBPF。

## 10.2 显式完整 Policy

```yaml
apiVersion: kubecap.io/v1alpha1
kind: CapturePolicy
metadata:
  name: web-libpcap
  namespace: shop
spec:
  workloadRef:
    kind: Deployment
    name: web
  captureMode: libpcap
  interface: any
  filter:
    protocols: [tcp, udp]
    sourceCIDRs: [10.0.0.0/8]
    destinationCIDRs: [2001:db8::/32]
    sourcePorts:
      - first: 1024
        last: 65535
    destinationPorts:
      - first: 53
        last: 53
      - first: 8080
        last: 8080
  bpfFilter: ""
  snapLen: 2048
  storeRaw: true
  maxPacketsPerSecond: 1000
  maxBytesPerSecond: 1048576
```

若改为 `captureMode: ebpf`，必须同时保持 bpfFilter 空、interface=any、snapLen 64..2048。libpcap 的 snapLen=0 表示完整包；显式 ebpf+0 在 Server 同步返回 400。

## 10.3 同 workload 冲突

```yaml
apiVersion: kubecap.io/v1alpha1
kind: CapturePolicy
metadata: {name: web-first, namespace: shop}
spec:
  workloadRef: {kind: Deployment, name: web}
---
apiVersion: kubecap.io/v1alpha1
kind: CapturePolicy
metadata: {name: web-second, namespace: shop}
spec:
  workloadRef: {kind: Deployment, name: web}
  captureMode: libpcap
```

若 web-first 创建更早，它获得 `Conflict=False/WorkloadSelected`，web-second 获得 `Conflict=True/WorkloadConflict` 且不创建 Session。删除 web-first 后 web-second 接管同 Pod 的现有 Session，而不是另造 Pod 身份。

## 10.4 Controller 生成的 Session（示例）

```yaml
apiVersion: kubecap.io/v1alpha1
kind: CaptureSession
metadata:
  name: web-observe-b58a43d3-0ed4-4e7e-a5a0-cd272a1c55e5
  namespace: shop
  labels:
    kubecap.io/policy: web-observe
    kubecap.io/pod-uid: b58a43d3-0ed4-4e7e-a5a0-cd272a1c55e5
  annotations:
    kubecap.io/config-hash: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    kubecap.io/config-generation: "2"
spec:
  policyRef: web-observe
  podUID: b58a43d3-0ed4-4e7e-a5a0-cd272a1c55e5
  podName: web-6f8d9c7b5-k2m4p
  nodeName: kind-worker
status:
  phase: Running
  sessionID: 3d6f2b70-2c64-4c82-9f2e-e6e236a9db51
  agentName: kubecap-agent-x7p2q
  captureMode: ebpf
  generation: 2
  received: 1200
  written: 1195
  dropped: 5
  transportLossUnknown: false
  conditions:
    - type: Ready
      status: "True"
      reason: CaptureRunning
      message: Agent capture is active
      observedGeneration: 3
      lastTransitionTime: "2026-12-03T00:05:00Z"
```

示例中 observedGeneration=3 是对象 metadata.generation 的观测值，与 capture generation=2 可以不同。若发生不可判定的 pre-Info/transport 终止，`transportLossUnknown:true` 会在后续代继续保持。

## 10.5 直接 K8s 弱校验的反例

```yaml
apiVersion: kubecap.io/v1alpha1
kind: CapturePolicy
metadata: {name: invalid-protocol, namespace: shop}
spec:
  workloadRef: {kind: Deployment, name: web}
  filter:
    protocols: [sctp]
```

该 item 在 OpenAPI 中只是 string，因此 CRD 没有协议 enum；Server API 会提前拒绝，直接 K8s 写则可能到 Session 才显示 `Failed/InvalidConfiguration`。生产操作 SHOULD 走 Server/CLI，而不是把 CRD schema 当成完整业务验证器。

# 11. 并发、错误和可观测性

| 区域 | 当前规则 |
| --- | --- |
| Session reconcile | MaxConcurrentReconciles=1，另有全局 reconcileMu 串行 Reconcile/stopAll。 |
| Policy watch | Policy/Pod 事件映射到同 workload Policy；Policy 事件 fan-out 同 workload 其他 Policy。 |
| Session watch | Session、目标 Pod、Policy、同节点 Agent Pod 都可触发 reconcile。 |
| status conflict | setSessionStatus/updateActiveStatus 内部 retry；初始化和 generation 写靠外层错误/requeue。 |
| 输入校验错误 | Server 同步 400；直接写的可表示无效配置在 Session Failed/InvalidConfiguration。 |
| K8s 读取错误 | 外层返回错误；run 内一般错误写 Degraded/KubernetesReadFailed。 |
| 身份错误 | Pod UID 同名替换为 Completed/PodReplaced；空 UID/node 改变为 Failed/PodIdentityChanged。 |
| 可观测字段 | Conflict、Ready、phase/reason/message、actual mode/fallback、agentName、计数和 unknown。 |

状态和 Conflict 是异步投影，不是创建响应中的实时采集证明。历史包读取仍以 `(sessionID,generation,sequence)` 为键，不能只凭 Session CR 是否存在或 Ready 判断数据完整性。

# 12. 测试与证据边界

| 层 | 文件与代表场景 |
| --- | --- |
| unit | `api/kubecap/v1alpha1/defaults_test.go`：全部默认、显式 0/false 保留。 |
| unit | `api/kubecap/v1alpha1/validation_test.go`：workloadRef 守卫和生成 CRD CEL 文本。 |
| unit | `internal/serverapi/policy_validation_test.go`：持久化前拒绝协议/CIDR/端口/16 项/mode/snapLen 溢出等。 |
| unit | `internal/controller/conversion_test.go`：默认 hash、owner、容器选择、请求校验、generation。 |
| unit | `internal/controller/session_controller_test.go`：最老策略、新 UID、新 Agent、handoff、Running/rollover。 |
| unit | `internal/controller/lifecycle_review_test.go`：未调度/无容器、删除接管、metadata/status 失败重试、跨代计数。 |
| Kind | `tests/e2e/rollout_test.go`：新 UID/新 Session、配置换模式、冲突相关路径、Agent replacement。 |
| CI | 当前 run 46926038596 在 3d9b72e 四个 job 全部 SUCCESS；默认 Kind functional/security 通过。 |

上述证据不覆盖所有恶意直接 CRD 编辑、所有 CRI/cgroup 变体或完整内核矩阵。真实集群 uninstall、真实 CA rotation、Wireshark 和指定八行 kernel/arch matrix 仍 NOT VERIFIED；可选 `web/src/api.test.mjs` 仍为 RED，不影响但也不得混入“全部通过”声明。

# 13. 已知限制与后续修正

1. **直接写校验弱**：后续可加强 CEL/webhook，但当前没有 webhook；不能把 Server 规则写成所有入口都已强制。
2. **Session spec 无 CRD immutability**：UID/node 靠 reconciler，policyRef 有意可变；直接编辑不是安全迁移机制。
3. **无 owner GC**：删除 Policy/Pod 不删除 Session CR，长期历史对象需另行 retention 管理。
4. **WorkloadMismatch 无生产者**：终态识别器虽列出它，当前没有 owner mismatch 的持续检测分支。
5. **两阶段 generation 非原子**：metadata/status 可短暂不一致；annotation R 是修复意图，不是事务日志。函数内不统一 conflict retry。
6. **状态非实时**：计数主要由 Stats/phase/reconcile 驱动；Agent.Received max 规则使三数不保证恒等。
7. **粘滞 unknown 不是计数**：true 不提供具体缺口数量；false 也不能替代其他 rate/ring/queue/write drops。
8. **命名不是身份权威**：hash 只用于稳定名称；SessionID/podUID/包键才是跨代与存储身份。
9. **后续变更规则**：新增 Policy 字段必须同时定义 Go/CRD 默认、严格 JSON、校验、hash/rollover 行为和双引擎语义；不能只改 Go struct 或总文档。

# 14. 一手源码索引

- 类型/默认/更新守卫：`api/kubecap/v1alpha1/capturepolicy_types.go`、`capturesession_types.go`、`defaults.go`、`validation.go`。
- 生成 CRD：`charts/kubecap/crds/kubecap.io_capturepolicies.yaml`、`kubecap.io_capturesessions.yaml`。
- HTTP 写路径：`internal/serverapi/policy_handlers.go`。
- 策略到请求：`internal/captureconfig/validation.go`、`internal/capture/mode.go`。
- 控制面：`internal/controller/policy_controller.go`、`conversion.go`、`session_controller.go`。
- 每代计数：`internal/ingest/ingester.go`。

本册应与[架构分册](./01-architecture-and-dataflow.md)、[生命周期分册](./03-capture-lifecycle.md)及[总技术规格](../technical-spec.md)同步变更。
