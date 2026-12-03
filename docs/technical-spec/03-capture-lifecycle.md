---
title: KubeCAP 采集生命周期
date: 2026-12-03
status: 当前实现（as-built）
scope: 从安装、Policy/Pod readiness、Capture 启动和运行到配置 rollover、工作负载滚动、策略接管、Agent 替换、断连重连、停止、进程关闭、升级与卸载的完整 as-built 状态机
source_baseline: f8d7130aa06992aaac88fc354b26e165d039bf8f；其后 3d9b72e 仅调整一个测试等待条件
---

# 1. 目的、范围与边界

本分册按当前代码的实际调用顺序描述一个 `CaptureSession` 从声明到终止的全部路径，特别区分 **controller-runtime 外层 Reconcile** 与已经存在的 **runCapture 长循环**。二者都处理 Policy/Pod/Agent 等待，但重试机制、phase 和清理责任并不相同，不能合并成一句“每两秒重连”。

- 字段、hash、代次和计数公式的定义见[《Kubernetes 资源合同》](./02-kubernetes-resources.md)。
- 组件、网络和资源容量的全局关系见[《总体架构与数据流》](./01-architecture-and-dataflow.md)。
- 完整引擎/RPC/存储合同和限制见[总技术规格](../technical-spec.md)。

**非目标**：当前没有断连窗口 backfill、跨 Agent 分布式 generation 锁、Server HA、Session owner-based GC 或“Running 即无损”的承诺。 Completed/Failed 是采集生命周期状态，不等于历史数据或 Session CR 被删除。

# 2. 生命周期参与者与所有权

| Owner | 拥有的状态/操作 | 明确不拥有的职责 |
| --- | --- | --- |
| Server API | 登录、SAR、Policy 持久化；同步拒绝非法 Server 请求 | 不直接启动引擎，不证明目标 workload 存在。 |
| Policy controller | oldest 选择、owner 解析、Session 创建/接管、初始 UUID/Pending | 不调用 Agent，不管理 run map。 |
| Session controller 外层 Reconcile | 身份检查、受控停止、启动新 run、Pending+2s 等待、状态写 | 不在持有 reconcileMu 时让多个 Session 并发 Reconcile。 |
| `runCapture` | 长循环、Agent 选择、代次修复、建流、运行、断连重连 | 不重用旧流，不回放历史包。 |
| `captureRun` | stop、configHash、 finalized/current counters、stopping、unknownLoss | mutex 保护字段，不是 Kubernetes 持久化替代品。 |
| Agent client | GetInfo/版本、Capture、首 Info、stream pump、Stop sync.Once | 不做用户/namespace 授权。 |
| Agent coordinator | 同 Session latest/pending/active/tombstone、跨代串行 | 不是跨 Agent 进程的分布式锁。 |
| Composite/engine | 模式选择、实际采集、Info/Packet/Stats、引擎本地清理 | 发事件后的 late error 不做同代双引擎回退。 |
| Ingester | input/queue/batch、最终写、损失核算、final flush | 不把三表部分提交当成原子成功/失败证明。 |
| Server 主进程 | application/admin/controller workers、Store 最后关闭 | 不持久化浏览器 session 或 Controller run map。 |
| Agent 主进程 | gRPC server、共享 eBPF engine 的有界关闭 | 不负责 Server 侧 ClickHouse drain。 |
| platformtls Manager | Secret 中的 TLS phase、证书和两端 rollout | 不热加载现有 TLS config，不跳过 Ready gate。 |

核心顺序不变量：同一 Session 的旧 Capture handler、旧 engine、旧 stream 和旧 ingestion 完全结束后，successor 才可运行。Controller 顺序、Agent coordinator 和 eBPF ownership 是三层不同保护。

# 3. Session 状态机总览

```text
[Policy 选中 + 匹配 Pod]
          |
          v
Pending/SessionPending
          |
          | 外层：无 Running 容器 / 无 Ready Agent
          |------> Pending + RequeueAfter=2s
          |
          | 外层：Policy NotFound（先 controlled stop）
          |------> Pending/PolicyDeleted + RequeueAfter=2s
          |
          | 持久化 hash/generation，启动 runCapture
          v
Pending/CaptureStarting
          |
          | 可信首 Info
          v
Running/CaptureRunning <--------------------+
          |                                 |
          | stream/ingest/K8s/version 失败  | 新代持久化 + 新首 Info
          v                                 |
Degraded -----------------------------------+
          |
          | run 内无容器/无 Agent：按 reconnect 可为 Pending 或 Degraded
          | run 内 Policy 删除：Pending + jittered exponential sleep
          |
          +--> Pod 不存在/同名 UID 替换 --> Completed
          |
          +--> hostNetwork/非法配置/身份改变 --> Failed

Completed：任何后续 reconcile 都不再启动。
Failed + 同 hash 的配置类终态：不重启；hash 改变可解锁实际配置类失败。
```

所有 phase 都不清除 `transportLossUnknown`。Running 只表示首 Info 可信，libpcap 的 Running 甚至不证明 tcpdump 已完成启动。

## 3.1 phase/reason 全表

| phase | reason | 触发和后续 |
| --- | --- | --- |
| Pending | SessionPending | Policy controller 初始化，等待同节点 Ready Agent。 |
| Pending | PolicyDeleted | 外层先停 run并 2s requeue；run 内则 sleepReconnect。 |
| Pending/Degraded | NoRunningContainer | 外层 Pending+2s；run 内按 reconnect 选 phase，仍指数退避。 |
| Pending/Degraded | AgentUnavailable | 初次/外层 Pending；已建立过代的 run 可 Degraded。 |
| Pending | CaptureStarting | generation 已持久化，正在连接。 |
| Running | CaptureRunning | 首 Info 已验证，写实际 mode/fallback。 |
| Degraded | KubernetesReadFailed | run 内一般 K8s 读取错误。 |
| Degraded | GenerationUpdateFailed | run 内重连的代次持久化失败。 |
| Degraded | AgentStreamFailed | Capture/首 Info/协议失败。 |
| Degraded | AgentIncompatible | 版本 major 不兼容，Capture 未发出。 |
| Degraded | IngestionQueueFull | queue drop 计数更新后立即回调写状态。 |
| Degraded | IngestionFailed | 非取消类 ingestion/write 错误，随后重连新代。 |
| Degraded | AgentStreamEnded | 普通 EOF 或无 unknown 的结束，无 backfill。 |
| Degraded | AgentTransportLossUnknown | unknown 已置位，message 明确末端交付不可判定。 |
| Completed | PodDeleted | 外层发现目标 Pod NotFound。 |
| Completed | TargetDeleted | runCapture 发现目标 Pod NotFound。 |
| Completed | PodReplaced | 同名 Pod 已换 UID。 |
| Failed | PodIdentityChanged | 空 UID 或 Session node 与当前 Pod node 不同。 |
| Failed | HostNetworkUnsupported | 拒绝 hostNetwork 目标，不退化为节点抓包。 |
| Failed | InvalidConfiguration | 请求、过滤或模式组合无效。 |

`terminalFailedConfiguration` 识别 InvalidConfiguration、HostNetworkUnsupported、PodIdentityChanged、WorkloadMismatch；当前没有 WorkloadMismatch 的产生分支。只有 phase=Failed 且 annotation hash 等于当前 hash 才锁住；Completed 不受 hash 影响。

# 4. 安装、进程启动与 readiness

## 4.1 安装有序路径

1. 管理员明确 kubeconfig/context，并在每个合格 Linux 节点预装 `/var/lib/kubelet/seccomp/kubecap/kubecap-agent.json`。
2. 选择外部 ClickHouse DSN，或显式启用单副本 demo；纯默认 values 没有可用存储地址。
3. `kubecap install` 先 Helm Get：存在则 Upgrade；仅 `driver.ErrReleaseNotFound` 进入 Install+CreateNamespace；其他 inspection 错误直接失败。
4. CLI 默认 `--wait=true --timeout=5m`，只支持重复 `--set`，没有 CLI `-f/--values`。
5. Chart 创建 CRD、RBAC、空 mTLS Secret、单副本 Server、DaemonSet Agent 和 NetworkPolicies；可选 Ingress/demo ClickHouse。
6. Helm Ready 只表示所等待资源就绪，不等于 Session Running、实际流量可见或内核矩阵通过。

## 4.2 Server 启动

1. 加载 Kubernetes config/clientset，要求 POD_NAMESPACE。
2. TLS Ensure 10 秒；随后最多 10 秒等待 ca.crt/client.crt/client.key 挂载，100ms 轮询。
3. 打开 ClickHouse；migration 30 秒，三次 CREATE 和三次 MODIFY TTL，任一失败停止启动。
4. 建 manager、Ingester/Hub、Agent client、HTTP Router 和 admin listener。
5. 并行启动 application、admin、manager；TLS refresh 每小时一次，每次 10 秒，后台失败只记录并等下一轮。
6. `/healthz` 仅进程处理路径；`/readyz` 共享 3 秒检查 K8s List 和 ClickHouse Ping。

早期启动失败用独立 10 秒关闭已打开 Store。Server 内存浏览器 session 不持久化，重启后用户重新登录。

## 4.3 Agent 启动

1. Linux-only；读取 TLS_DIR、PROC_ROOT、NODE_NAME。
2. BTF 能力仅是 `/sys/kernel/btf/vmlinux` 可 stat；libpcap 能力仅是 tcpdump/nsenter/ip 均可 LookPath。
3. 上报链接版本、trim 后 `uname -r` 和 GOARCH。
4. 加载固定 URI mTLS，默认监听 :9443；TCP probe Ready 不代表 GetInfo/Capture 成功。
5. eBPF Manager 是懒加载；真正 memlock、verifier、ring、TC 和权限错误到首次使用时才暴露。

# 5. Policy、Pod readiness 与 Session 创建

## 5.1 Policy 入口

1. Server mutation 先要求有效 session、Origin+CSRF 和 core `pods/capture` SAR。
2. 严格 JSON、默认和业务校验成功后才 Create/Update；workloadRef 不可变。
3. Policy controller 在同 namespace/同 workloadRef 中按 creationTimestamp、name 选最老未删除对象。
4. 非选中者只写 Conflict=True/WorkloadConflict，不创建 Session。
5. 选中者解析 Pod controlling owner：StatefulSet 直接；Deployment 经 ReplicaSet controlling owner。
6. 跳过删除中、空 UID、空 nodeName 的 Pod；此阶段不要求 Pod phase 或容器 Running。
7. 每 Pod UID 创建/接管一个 Session；新对象 Pending/SessionPending，UUID 在此时生成。

## 5.2 外层 Reconcile 的精确顺序

以下为 `SessionReconciler.Reconcile` 当前顺序；任何普通 K8s 错误默认向 controller-runtime 返回：

1. Session NotFound：stopActive、clearPending，无 status 可写。
2. Pod NotFound：stopAndGetRun，保留 snapshot，写 `Completed/PodDeleted`。
3. Policy NotFound：stopAndGetRun，保留 snapshot，写 `Pending/PolicyDeleted`，返回 **2 秒 RequeueAfter**。
4. 同名 Pod UID 非空且与 Session 不同：停止并写 `Completed/PodReplaced`。
5. Pod UID 空或 Session node 与当前 node 不同：停止并写 `Failed/PodIdentityChanged`。
6. active run 且 hash 相同：只 updateActiveStatus，不新建流。
7. active run 但 hash 不同：先完整停止，继承 finalized counters。
8. phase=Completed，或同 hash 的配置类 Failed：直接返回。
9. hostNetwork：写 Failed/HostNetworkUnsupported。
10. 无 Running 且有 ContainerID 的普通容器：写 Pending/NoRunningContainer，**2 秒 RequeueAfter**。
11. 无同节点 Ready Agent：写 Pending/AgentUnavailable，**2 秒 RequeueAfter**。
12. prepareSessionGeneration；失败返回错误，尚未调用 Agent。
13. ToCaptureRequest；no-container 仍 Pending+2s，其他错误 Failed/InvalidConfiguration。
14. 写 Pending/CaptureStarting。
15. 用 `context.WithoutCancel(root)` 创建 run，放入 map，启动 `go runCapture(run)`。

`context.WithoutCancel` 是有意的：manager root 取消不能抢先断开 RPC，shutdown runnable 必须显式 stopAll，使远端 Stop 先于本地 stream cancel。

# 6. 正常 Capture 启动与运行

## 6.1 Controller 到 Agent 的有序建流

1. runCapture 读取 Session、当前 policyRef 指向的 Policy 和 Pod。
2. 检查 hostNetwork、Running 普通容器；选择同节点 Running、有 PodIP、未删除、Ready=True 且身份 label 匹配的 Agent。
3. Agent 身份 labels 三选一：`app.kubernetes.io/name=kubecap-agent`；或 component=agent && part-of=kubecap；或 app=kubecap-agent。多候选按 namespace/name 取第一。
4. 选择 Pod `containerStatuses` 中第一个 Running 且 ContainerID 非空项；不使用 initContainerStatuses。
5. 计算完整默认化 spec hash，先 ordinary Update annotations，再 Status().Update generation；两步成功前不调 Agent。
6. 建 mTLS connection，先 GetInfo；版本完全相同，或 trim 可选 v 后数字 major 相同才兼容。跨 major 写 AgentIncompatible，未发 Capture。
7. 构造 proto 请求，`startDeadline=Server now+5min`；Stop registrar 在 Capture RPC 发出前安装。
8. Agent 在改 coordinator 状态前检查 deadline：nil/非法 InvalidArgument，`deadline<=now` DeadlineExceeded，超过 now+10min InvalidArgument。
9. Agent 校验 request，coordinator 登记 latest/pending；有 active 前任则取消并等整个旧 Capture handler release。
10. Composite 选择引擎并启动；RPC 要求引擎首事件恰好为 Info。
11. Controller 收到并验证首 Info 后才写 Running/CaptureRunning、实际 mode/fallback，创建该代 Ingester Stats。
12. 启动 Ingester 并消费 PacketBatch/Stats/terminal error；sequence 每代从 1 开始。

Agent start deadline 只在入口检查一次；pending 等前任超过该时刻后仍可激活，因此当前是 admission deadline，不是 activation hard deadline。

## 6.2 Agent coordinator 状态

```text
新 ID/gen N：不存在 -> pending(N) -> active(N) -> completed/tombstone(N)
active(N)+gen N+1：pending(N+1) + cancel active(N)
                  -> 等 active(N).done（整个 handler deferred release）
                  -> active(N+1) -> completed(N+1)
```

- generation<=latest 永远 stale；保留期内更高 generation 可替代 completed。
- gen3 在 gen2 pending 时到来：latest=3，gen2 放弃，gen3 等原 active。
- Stop 可取消 pending 和 active，并依次等两者 done；成功表示 handler 已释放，不只是已发送 cancel。
- completed tombstone 默认 10 分钟、4096 Session；active/pending 不回收。满时拒绝新 ID 为 ResourceExhausted，不逐出未到期记录。
- UUID 永不复用是 tombstone 过期后的长期防重放前提。

## 6.3 引擎启动与 Info 的差异

- eBPF 先定位 PID/netns/宿主 peer，再注册 ownership、更新 map、attach ingress/egress；两侧成功才发 Info(mode=ebpf,linkType=1)。
- libpcap 在 FindPID、cmd.Start 和 PCAP global header **之前**发 Info，linkType=0，hostInterface 只是请求 interface；随后定位、接口、BPF 或进程错误仍可能终止流。
- auto 仅在 eBPF 未发任何事件、context 未结束、错误链含 CapabilityError 且 libpcap 可用时回退；FallbackReason 记录 capability 错误。
- 显式 ebpf、普通错误、已发 Info/Packet/Stats、取消或 libpcap 不可用均不回退。late ring/clock/detach 错误走重连新代，不启动同代第二引擎。

## 6.4 Running 期间

1. Agent 组批最多 256 包，10ms flush 部分批，单事件默认 3 MiB；Stats 前/结束时 flush。
2. Controller pump 校验包身份和结构，深拷贝数据；packets/stats/error channel 容量 256/16/1。
3. Ingester 每包 Received++ 后非阻塞入每代 queue；满则丢新包、QueueDropped++，再写 Degraded/IngestionQueueFull。
4. consumer 解码、应用解析、append packets/raw/messages；storeRaw=false 只抑制 raw。
5. batchSize=5000 或 500ms timer 触发 WriteBatch；成功才 Written/Publish，失败不 publish。
6. Agent Stats 到达时保存最近快照并 updateActiveStatus；不是每批都写 Kubernetes status。
7. RST、双 FIN、代结束 Close 释放重组状态；共享 512 MiB ledger 超限只 disable 应用解析，不停止基础包写入。

# 7. 配置变更 rollover

触发源是完整默认化 Policy spec 的 SHA-256 变化，包括 storeRaw；Policy 名本身不进入 spec hash，但 workloadRef 不可变。

1. 外层 Reconcile 发现 active.hash!=H。
2. `stopRun` 标 stopping=true，取当前 Stop。
3. 用独立 mTLS 连接 `StopCapture(sessionID,Gold)`，最多 10 秒等待 pending/active handler release；失败 latch unknown。
4. Stop 返回后 cancel 本地 Capture 并关闭原连接；再 cancel run，等待旧 stream 和 Ingester final flush 完成。
5. 旧代 counters 合入 finalized totals，并放 pending 供后续 status 写恢复。
6. 计算目标 G：优先复用 annotation 中 R>P，否则 P+1；先 metadata 后 status 持久化。
7. 写 Pending/CaptureStarting，创建新 run；runCapture 再次读取最新对象和 hash。
8. Agent 同 Session 新 G 再经 coordinator 等旧 handler release；eBPF 另等旧 TC/map/interface ownership 清理。
9. 新首 Info 后 Running；SessionID、累计计数和 unknown 保留，新代 sequence 从 1。
10. 旧代数据仍可查询；跨代 link type 不同的 PCAP 需用 generation 缩小范围。

没有断流窗口 backfill。storeRaw 切换不 retroactively 改旧 raw；只影响新代持久化。metadata 成功/status 失败时重试复用 R，不多加一代。

# 8. 工作负载 rollout、Pod 删除与身份变化

## 8.1 正常滚动更新

1. Deployment/StatefulSet 产生新 Pod UID，Policy controller 创建新 Session 和新 UUID。
2. 新 Pod 已调度但无 Running 容器时，其 Session Pending+2s；Ready Agent/容器满足后独立启动。
3. 同名旧 Pod 的当前 UID 与旧 Session 不同，旧 Session 停止并 Completed/PodReplaced。
4. 若 Pod 已不存在，外层写 Completed/PodDeleted；run 内发现则 Completed/TargetDeleted。
5. 旧、新 SessionID 不同，即使 Pod name/workload 相同也不会混写包键。
6. Completed Session 永不因 reconcile/hash 再启动；CR 保留供历史查询。

## 8.2 身份和 hostNetwork

- 空 UID 或 node 改变为 Failed/PodIdentityChanged；不静默把 Session 移到另一节点。
- hostNetwork 在构造请求前即 Failed/HostNetworkUnsupported；不为完成生命周期退化为整节点抓包。
- 新 Pod UID 总是新 Session；同 Pod 的配置变化/断连才复用 SessionID 并推进 generation。
- Session 无 ownerReference；Pod/Policy 删除不依赖 GC 删除 CR。

# 9. Policy 删除与 handoff：两条不同路径

## 9.1 外层 Reconcile 路径

1. 当前 Session.spec.policyRef 的 Policy Get 返回 NotFound。
2. 若 active run 存在，先执行完整 controlled stop，保留 counters。
3. 写 Pending/PolicyDeleted，message=`Waiting for a replacement CapturePolicy`。
4. 返回 `RequeueAfter=2s`；这不是 reconnect exponential backoff。
5. Policy watch fan-out 使同 workload 的次老 Policy reconcile。
6. 次老者按 PodUID 找到现有 Session，改 policyRef 和 policy label，清 ownerReferences；保留对象名、UUID、历史计数。
7. 后续 Session reconcile 按新 spec hash 和 reconnect 规则持久化代次并恢复；同 hash handoff 也不改变 Pod/Session 身份。

若没有替代 Policy，Session 可持续 Pending；不会靠 owner GC 消失。

## 9.2 已建立 runCapture 的路径

1. run 在下一次循环开头读取 Policy 得 NotFound。
2. 写同一 Pending/PolicyDeleted，但不进入外层“先 stop active run”的分支，也不返回 RequeueAfter。
3. 调 `sleepReconnect(ctx,attempt)`，随后 attempt++ 并继续同一 run。
4. 因而实际 delay 是当前 attempt 的 jittered exponential reconnect，不是固定 2 秒。
5. 替代 Policy 出现后，同一循环读取新引用，按 hash/reconnect 恢复。

同理，run 内无 Running 容器或无 Agent 不用外层 2 秒结果：首轮 reconnect=false 时 phase=Pending；建立过代次后的 reconnect=true 时为 Degraded，reason 仍 NoRunningContainer/AgentUnavailable。后续 ToCaptureRequest 的 no-container 分支会把 reconnect 重置为 false 并写 Pending，但仍走 sleepReconnect。

# 10. Agent replacement/restart 与 stale TC

1. Agent Pod 删除/进程退出导致 Capture stream 终止；Controller 保存实际 terminal error，非预期错误 latch unknown。
2. 等旧 stream、Agent channels 和 Ingester 完全结束，当前代计数合入 finalized totals。
3. Session 按 AgentStreamEnded/AgentTransportLossUnknown 等进入 Degraded，并以新 generation 重连；不重放旧流。
4. 新 Agent 必须同节点、Running、Ready、有 PodIP 且 label 匹配；Controller 再 GetInfo/version gate。
5. 新 Agent eBPF Manager 初始化遍历 TC filters，只删除类型为 BpfFilter 且名称精确为 `kubecap` 的 stale filters；不删外部 filters、clsact qdisc 或旧名称。
6. Controller 持久化更高 generation 后 Capture；同 Agent 内 coordinator/TC ownership 再防同 Session 双代并行。
7. 新首 Info 后 Running；断连窗口不补抓，unknown 若已置位继续保留。
8. 若旧 Agent detach/rollback 失败使共享 Manager sticky terminal，后续 eBPF 在 setup 前以普通 runtime error 拒绝；应修复主机/TC 并重启或替换 Agent，不能当 auto capability fallback。

Agent 内 coordinator 不能当跨 Agent 分布式锁。Controller 先终结旧 run、Server Recreate 单副本拓扑和新 Agent stale cleanup 共同构成当前替换保证。

旧 Agent 收到进程信号时的关闭顺序与替代后的新 Capture 是两条路径：`GracefulStop` 只等待 active Capture，不取消其 stream；共享 10 秒预算耗尽后的 `server.Stop()` 才强制取消 in-flight RPC，随后驱动 libpcap stream/stdout/Wait 清理。精确顺序见第 15.2 节。

# 11. 断连、重连与退避算法

## 11.1 流结束处理顺序

1. Agent pump 结束，保留非 nil terminal error；关闭 packets/stats/errors channels。
2. `consumeGeneration` 收到非预期 terminal error时先 latch unknown，再让 controlled-stop 状态参与后续判断。
3. Ingester 正常关闭时 drain 已接受 queue 和最后部分批；写失败则按当前批、queue、input 核算损失。
4. `finishGeneration` 合并当前代 snapshot，清 current/Agent Stats。
5. run 已取消或 stopping 则直接返回；否则非取消 ingest error 写 Degraded/IngestionFailed 并重连。
6. streamErr==nil 时补 `Agent stream ended; reconnecting without backfill`，reason=AgentStreamEnded；普通干净 EOF 本身不 latch unknown。
7. unknown=true 时 reason=AgentTransportLossUnknown，message 明示不可判定。
8. sleep 后持久化新 generation，再建新 Capture；旧 gRPC 流和旧代包不重放。

## 11.2 精确 backoff

默认 minimum=250ms、maximum=5s。配置 maximum<minimum 时先回默认 maximum；若仍小于 minimum 则 maximum=minimum。

```text
base(attempt) = min(maximum, minimum * 2^attempt)   // 受检地封顶
jitterRange   = base/2
delay         = base-jitterRange + UniformInteger[0,jitterRange] 纳秒
              = 均匀分布于 [base/2, base]
```

| attempt | base | 实际 delay 范围 |
| ---: | ---: | ---: |
| 0 | 250ms | 125..250ms |
| 1 | 500ms | 250..500ms |
| 2 | 1s | 500ms..1s |
| 3 | 2s | 1..2s |
| 4 | 4s | 2..4s |
| >=5 | 5s | 2.5..5s |

timer 可被 run context 取消。同一 run 的 attempt 不因一次 Running 显式重置，后续断连可能直接从较高档继续。外层 Pending 的 2 秒 RequeueAfter、ClickHouse 25..200ms retry、浏览器 100ms..2s reconnect 都是不同机制。

# 12. pre-Info 停止与失败所有权

## 12.1 正常 pre-Info 停止

1. Agent client 在 Capture RPC 发出前创建 Stop 闭包并通过 registrar 发布。
2. 因此初始 Info Recv 阻塞时，另一个外层 Reconcile 仍能取得 Stop。
3. Stop 由 sync.Once 包装；在**独立 mTLS 连接**上调用 StopCapture。
4. Agent 取消当前 pending/active，等待两者完整 handler release后才确认。
5. Stop 随后 cancel 本地 Capture context 并 close 原 connection。
6. stopRun 再 cancel run 并等 run.done；Ingester 执行 coordinated final flush。
7. 若这是 Pod 删除，最终可 Completed；若 Capture 已发出且 pre-Info 交付不可对账，unknown=true 保留。

## 12.2 Capture 发出后的初始失败

- Capture 调用、首个 Recv、首事件非 Info 等失败都会先走 `failAfterIssuance`：10 秒内 Stop，再返回带 Stop handle 的错误。
- runCapture 看到非 nil `stream.Stop` 时**无条件** `markTransportLossUnknown`，再用同一 once handle Stop；Stop 成功也不能证明 pre-Info 排队包完整交付。
- 随后写 Degraded/AgentStreamFailed，cancel generation，并按 reconnect sleep 重试；若外层正在停止则走对应终态。
- Capture 尚未发出的请求校验、GetInfo 或版本不兼容没有 post-issuance Stop handle，不按该规则自动置 unknown。
- Agent/Manager 仍负责已创建 TC/map/子进程的本地回滚；Controller 负责远端 Stop 和本地 channels/ingestion；双方都不能单独证明网络包零损失。

# 13. 受控停止与终止交付判定

## 13.1 controlled stop 的精确顺序

```text
外层 Reconcile / stopAll
  -> run.stopping=true
  -> Stop(ctx<=10s)
       -> 独立连接 StopCapture(session,generation)
       -> Agent 取消 pending/active 并等 done
       -> cancel 本地 Capture + close 原连接
  -> 若 Stop 错误：unknownLoss=true
  -> run.cancel()
  -> Ingester CancelCapture 停止 producer/关闭 input
  -> WithoutCancel(parent)+10s final flush，drain queue/最后批
  -> 等 run.done
  -> finalized counters + unknown 投影到 Session/终态
```

Stop 失败不跳过本地 cancel 和 ingestion drain。`stopRun` 等 run.done 没有自身独立总 deadline；Server 进程另以共享 10 秒预算等待 worker，但 Ingester 最后 pumpDone 也没有独立额外 deadline，生产依赖 Agent channels 正常关闭。

## 13.2 什么才算 clean cancellation

只有以下可视为预期：

1. 错误链递归地只含 context.Canceled/DeadlineExceeded；或
2. gRPC code 为 Canceled/DeadlineExceeded，且 message 精确为 `context canceled`/`context deadline exceeded`。

以下均不是 clean：

- 任何含 `transport delivery unknown` 的错误；
- 真实 RPC Unavailable/Internal 等；
- joined cancellation+cleanup failure；
- StopCapture 未获确认；
- Capture 已发出的 pre-Info 失败。

Agent `finish` 先 cancel engine，drain events 并保留最后 Stats；发送失败/流结束时未发送 batch 和后续 packets 记 discarded，transportDropped 加入最终 QueueDropped。只要 discarded>0，终止错误追加 `transport delivery unknown (discarded=N)`，即使状态码是 Canceled 也不是零损失证明。

普通非受控 io.EOF 是特殊边界：只写 AgentStreamEnded 并新代重连，不因 EOF 本身置 unknown；不能宣称“所有非受控结束都 unknown”。

# 14. Ingestion 过载、ClickHouse outage 与恢复

1. Agent 包/字节 bucket、ring 和内部 queue 先形成有界损失，Stats 周期/终止上报。
2. Server 每代 queue 满时丢新包，计 QueueDropped 并立即可见 Degraded；不会无限反压 Agent。
3. ClickHouse 每表首次+4 retry，25/50/100/200ms，仅白名单暂时错误；context cancel/permanent error 不重试。
4. 整批仍失败时，当前未成功批和 queue 长度计 WriteDropped（parent 未取消）或 Abandoned（parent 已取消）；pump 继续 drain input并逐项核算。
5. writer error 后 cancel producer/internal context，等 pump 退出并上抛；Controller 写 IngestionFailed，旧代结束后新代重连。
6. 失败批不 publish；三表可能部分落库，重试复用业务键，查询 canonicalization 去重。
7. 数据库恢复后 readiness Ping 恢复，新批 Written 增长且 API 可查；断连/未抓窗口没有 backfill。

最终独立 Kind overload 运行验证了有界降级和恢复：总 31,069 drops = Agent queue 1,702 + ingest queue 260 + ingest write 29,107，outage drop delta=29,367，恢复后两个 Session 都继续 Written/query-visible。该运行没有 live recorder，不能据此宣称 overload live 无 gap。

# 15. Server 与 Agent shutdown

## 15.1 Server

触发源为 SIGINT/SIGTERM，或 application/admin/manager 任一返回。

1. cancel 派生 context，停止 controller/capture/certificate refresh 驱动。
2. 在一个**共享 10 秒总预算**内并行 application.Shutdown 与 admin.Shutdown。
3. 等 application/admin/controller 三个 worker 全退出；manager shutdown runnable 调 Session stopAll。
4. stopAll 在 reconcileMu 下快照 runs，并对所有 run 并行执行 controlled stop；每代 Ingester 可用 10 秒 final-flush context。
5. worker 全退出后才 Store.Close；最终 ClickHouse close 也使用同一总预算剩余时间。
6. 任一步超时返回组合错误；启动失败路径另有独立 10 秒 bounded Store.Close。
7. 浏览器 opaque sessions 全在内存，进程重启后需重新登录。

Store 最后关闭避免最终 batch 与连接关闭竞争。超时返回不等于异步 goroutine 已被操作系统强杀；进程退出语义仍由主进程和容器运行时完成。

## 15.2 Agent

1. SIGINT/SIGTERM 或 gRPC Serve 返回进入同一清理路径；grpc.ErrServerStopped 归一为 nil。
2. 在共享 10 秒预算内先启动 `GracefulStop`；它停止接受新工作并等待 active Capture RPC，**不主动取消这些 RPC**。活跃 Capture 可使 graceful 等待耗尽预算；超时则 `server.Stop()` 强制取消 in-flight RPC，并等 graceful goroutine。
3. 随后启动共享 eBPF `Engine.Close`，只等待剩余预算；预算耗尽可立即返回 cleanup 超时错误。
4. eBPF Close 幂等：取消 captures、关 ring reader、等 readLoop/subscriber cleanup、关闭 programs/maps并 join 错误。
5. libpcap 无独立 Close，也没有独立进程关闭 timeout；只有 stream 被强制 Stop 等路径取消后，才由 stream cancel、stdout close 和子进程 Wait 驱动清理。
6. Serve、graceful 和 Engine.Close 错误 join；已有 sticky terminal 也可使进程错误退出。

# 16. TLS 续期与 CA rotation 对采集的影响

## 16.1 leaf 续期

- CA ECDSA P-256、10×365 天；leaf 90 天且不超过 CA NotAfter；到期前 30 天续期。
- leaf 缺失、keypair/URI/chain/EKU 无效或进入续期窗口会重签；stable 单 CA 保留 CA。
- Server 启动 Ensure 一次，之后每小时一次，每次 10 秒；后台失败只记录，下一轮重试。
- Secret 更新后先 roll Agent DaemonSet，再 roll Server Deployment；现有进程不热加载 TLS config。
- Agent rollout 引发第 10 章的断连/替换/新代恢复；Server rollout 使用 Recreate并执行第 15 章关闭。

## 16.2 stable -> trust -> leaves -> stable

| 阶段 | Secret/rollout | Ready gate 后才做什么 |
| --- | --- | --- |
| stable | 单 CA、两张当前 leaf；可仅续 leaf。 | CA 进入 30 天窗口则启动 trust。 |
| trust | 生成 new CA/key；ca.crt=old+new；旧 leaf 不变；滚两端。 | 所有目标 active Pods Running+Ready 且 trust/cert fingerprints 匹配，才签 new-CA leaves。 |
| leaves | 两张 leaf 由 new CA 签发；继续滚两端。 | 全部 active Pods Ready 且 leaves fingerprints 匹配，才把 ca.crt 缩为 new CA。 |
| stable | 移除 old CA，再滚两端。 | 回到正常续期。 |

任一目标 workload 没有 active Pod，或 Pod 删除中/非 Running/非 Ready/fingerprint 不符，当前 phase 停住。重启从 Secret annotations/data 恢复；旧版无 phase 的多 CA Secret 按 leaf issuer 推断。Secret 写和 workload update使用 resourceVersion conflict retry。

真实集群 CA rotation 仍 **NOT VERIFIED**；Go 单测的三阶段/混合握手不能替代真实滚动证据。

# 17. Upgrade 与 uninstall

## 17.1 Upgrade

1. `kubecap install` 对现存 release 执行 Helm Upgrade；Chart 强制 Server 单副本 Recreate。
2. release 镜像版本以 ldflags 为准，运行时 KUBECAP_VERSION 不能重标；Server/Agent 在 Capture 前 GetInfo。
3. 完全相同版本兼容；否则只比较可解析的数字 major，同 major 兼容，跨 major Session Degraded/AgentIncompatible。不是完整 SemVer 或最低 minor 保证。
4. Server 替换按第 15 章停止 run；新 Server 从 CR status/annotations 重建，不以内存 run map 为权威。新 Capture 遵循更高 generation。
5. Agent 替换按第 10 章恢复，并清精确 KubeCAP stale TC filters。
6. ClickHouse migration 仅 CREATE IF NOT EXISTS + MODIFY TTL；旧列、ORDER BY、engine、partition 需要显式迁移，不会自动升级。
7. TLS manager 可恢复旧 phase；Secret/rollout fingerprint 使续期/rotation 在重启后继续。

默认 Server/Agent image 都是 latest 且 tag 可独立配置，部署层不保证一致；运行时只挡跨 major，不应把“install 成功”当成全部混合版本已验证。

## 17.2 CLI uninstall

1. 必须显式 `kubecap uninstall --yes`；默认 yes=false 会拒绝。
2. Helm Uninstall `Wait=true`，默认 `--timeout=5m`；失败则不删 CRD。
3. Helm 成功后依次只删除 `capturepolicies.kubecap.io` 和 `capturesessions.kubecap.io`；NotFound 忽略。
4. release 已删而 CRD 清理失败时返回“release 已卸载但清理失败”的部分完成错误。
5. 不删除 embedded ClickHouse StatefulSet 已创建 PVC、ClickHouse 数据或 namespace；外部数据同样保留。
6. standalone `helm uninstall` 不执行额外 CRD 删除，遵循 Helm `crds/` retention。
7. raw/metadata 的 TTL 与平台 uninstall 是不同生命周期；管理员需显式备份、迁移或清理 retained 数据。

真实集群 uninstall **NOT VERIFIED**；当前只有代码/单测和渲染级证据，不能写成真实卸载已验收。

# 18. 失败路径与清理责任矩阵

| 失败/事件 | 首先检测者 | 状态/错误 | 清理 owner 与下一步 |
| --- | --- | --- | --- |
| Policy/Pod/Session 初始化 K8s 错误 | 对应 controller | 返回 reconcile error | controller-runtime 再 reconcile；无 Agent 调用。 |
| 外层无容器/无 Agent | Session Reconcile | Pending + 2s | 尚未建 run；由 watch/requeue 再试。 |
| run 内无容器/无 Agent | runCapture | Pending 或 Degraded | sleepReconnect，同 run 再试。 |
| Policy 删除 | 外层或 run | Pending/PolicyDeleted | 外层先 controlled stop+2s；run 内指数退避。 |
| metadata generation 写失败 | prepareSessionGeneration | 外层返回；run 可 Degraded | 未调新 Agent；下轮重新计算/写入。 |
| status generation 写失败 | 同上 | GenerationUpdateFailed（run） | annotation 保留 R；下轮复用，不跳代。 |
| GetInfo/版本失败 | Agent client | AgentStreamFailed/AgentIncompatible | Capture 未发；关闭连接，无 post-issuance unknown。 |
| Capture 后首 Info 失败 | Agent client/run | Degraded + unknown | 独立 Stop、local cancel、ingestion drain，再重连。 |
| eBPF 初始 capability | Composite | auto 可回退；显式失败 | eBPF 清理已建 attachment；成功回退只运行 libpcap。 |
| eBPF late/terminal | Manager/RPC | Internal/Degraded | 无同代回退；sticky 时修复/替换 Agent。 |
| libpcap 启动/BPF 失败 | libpcap/RPC | 可已 Running 后 Degraded | 子进程/stdout/stderr回收，Controller 新代重连。 |
| stream EOF/error | Agent pump/run | AgentStreamEnded 或 unknown reason | drain 旧代，指数退避，新代，无 backfill。 |
| ingest queue 满 | Ingester | Degraded/IngestionQueueFull | 丢新包、计数；当前代继续，不靠无限阻塞。 |
| ClickHouse 写失败 | Store/Ingester | WriteDropped/Abandoned，IngestionFailed | 不 publish；停旧代，新代；管理员恢复数据库。 |
| Pod 删除/替换 | 外层/run | Completed | controlled stop+final flush；CR 保留。 |
| hostNetwork/非法配置 | Controller/Agent | Failed/InvalidConfiguration 等 | 不启动或回滚；同 hash 配置终态不重启。 |
| StopCapture 失败 | stopRun | unknown=true | 仍本地 cancel/drain；不伪装完整交付。 |
| Server/Agent 关闭超时 | 进程入口 | joined cleanup error | Server 最后才 Store.Close；Agent 强制 Stop/有界 eBPF Close。 |

runCapture 内多数 `setSessionStatus(...)` 返回值被有意忽略，随后沿当前终止或重试路径继续；外层 Reconcile 则把普通读取/初始化/generation 错误返回。不能把 run 内一次 status 写失败描述为立即退出进程。

# 19. 具体端到端顺序示例

场景：shop/web Deployment 初始使用 auto/eBPF，随后改为 libpcap，再删除最老 Policy 由同配置的新 Policy 接管，最后删除 Pod。

```text
T0  POST Policy web-first
    -> SAR/default/validation -> K8s 201
    -> oldest=web-first -> Pod UID=A -> Session S/UUID=U -> Pending
T1  普通容器 Running、Agent Ready
    -> H1、G=1 先 metadata 后 status
    -> GetInfo 版本兼容 -> Capture(U,1) -> eBPF Info -> Running
T2  改为 captureMode=libpcap
    -> H2!=H1 -> StopCapture(U,1) 等 handler release
    -> local cancel + final flush -> G=2 持久化
    -> Capture(U,2) -> 早 Info(libpcap,linkType=0) -> Running
    -> 后续 Packet.linkType 来自 PCAP header；旧新代均可用完整键查询
T3  删除 web-first，存在次老 web-second
    -> 外层先 Stop -> Pending/PolicyDeleted + 2s
    -> web-second oldest -> 接管同一 S/U，改 policyRef/label
    -> 若 spec hash 仍 H2，按 reconnect 规则推进/修复 G，再 Capture
    -> 对象名、UUID、累计计数、unknown 均保留
T4  Pod 删除
    -> StopCapture 当前 G，等 Agent release -> final flush
    -> Completed/PodDeleted；Ready=False
    -> Session CR 与已持久化历史保留，不由 owner GC 删除
```

若 T2 的首 Info 前失败，Capture 已发出，所以即使 Stop 成功也置 transportLossUnknown=true；若只是 GetInfo 版本不兼容，Capture 未发出，不走该 unknown 规则。若 T3 是 runCapture 自己读到 Policy 删除，则 2 秒 RequeueAfter 换成当前 attempt 的 jittered sleep。

# 20. 测试、CI 与验证边界

| 层 | 具体文件与代表场景 |
| --- | --- |
| unit | `internal/controller/session_controller_test.go`：最老策略、新 UID、Agent 选择、真实 mTLS、首 Info、配置变更等。 |
| unit | `internal/controller/lifecycle_review_test.go`：未调度/无容器、删除 handoff、代次写失败、pre-Info Stop、controlled stop、unknown 持久。 |
| unit | `internal/agent/rpc/coordinator_test.go`、`stream_review_test.go`、`service_test.go`：pending stop、跨模式串行、stale/tombstone、终止 drain。 |
| unit | `internal/ingest/ingester_test.go`：queue/write/abandoned 守恒、input drain、final flush、publish-after-write。 |
| unit | `cmd/kubecap-server/main_test.go`、`cmd/kubecap-agent/main_test.go`：共享关闭预算、Store 最后关闭、final ingestion。 |
| unit | `internal/platformtls/manager_test.go`：leaf renewal、三阶段、Ready gate、重启恢复、混合 mTLS。 |
| unit | `internal/cli/install_test.go`、`policy_test.go`：upgrade/uninstall 顺序、选择性 CRD 删除和确认。 |
| Kind | `tests/e2e/rollout_test.go`：rollout、新 Session、换模式、Agent restart/TC cleanup、ClickHouse outage/recovery。 |
| 性能 | `tests/e2e/performance_test.go`：默认 acceptance/overload 资格、稳定代次和恢复；这些不是 CI 默认步骤。 |

当前 GitHub Actions run **46926038596** 在 `3d9b72e` SUCCESS，Go unit/race/vet、ClickHouse integration、Web、Kind functional/security 四个 job 全通过。CI 不运行 30 分钟 acceptance/90 秒 overload；独立最终 acceptance 记录 8,911,340 live packets、p95=511.616751ms、零 internal queue drops，overload 有上述明确损失与恢复证据。

以下仍 **NOT VERIFIED**：Linux 5.8/5.15/6.1/6.6 × amd64/arm64 八行、Wireshark、真实 uninstall、真实 CA rotation、其他 CNI/Ingress/内核组合。可选 `web/src/api.test.mjs` 仍为 RED fixture；不能因 CI Web job 通过而宣称所有 Web 脚本通过。

# 21. 已知限制与后续修正

1. **无 backfill**：Agent 断连、rollover 和 Agent replacement 都不补抓窗口；浏览器只能 reconciliation 已持久化数据。
2. **两套等待不可混淆**：外层 Pending+2s 与 run-loop 250ms..5s jittered exponential 的 owner/phase/attempt 不同。
3. **libpcap 早 Info**：Running 不证明 tcpdump ready；若需强 readiness，后续必须改变 Info 时序并加真实子进程回归。
4. **start deadline 仅 admission**：pending 可越过 deadline 激活；若合同要求激活硬截止，需修改 coordinator/pending context。
5. **clean EOF 不置 unknown**：协议层存在该路径；后续需明确是否把意外 EOF 纳入 unknown并测试。
6. **最终等待前提**：FinalFlushTimeout 限制写 context，但最后 pumpDone 无独立 deadline；生产依赖 Agent channels 正常关闭。
7. **run 内状态写非硬失败**：多数状态写错误被忽略并沿重试路径继续，瞬时 Kubernetes status 可滞后。
8. **eBPF sticky terminal 的 blast radius**：detach/rollback/ring/clock 等可影响共享 Manager 的其他 Session；需主机修复/Agent 替换，不是自动 capability 回退。
9. **stale TC 名称范围**：只清精确 kubecap filter，旧名称不会清；外部 TC priority 竞争也不自动重试。
10. **升级保证有限**：只有 major gate，latest/独立 tags 不保证一致；schema migration 不升级旧列/键/engine。
11. **真实运维证据缺口**：真实 uninstall/CA rotation/kernel matrix 未执行；READY/CI PASS 不等于完整完成。
12. **后续变更纪律**：修改任何停止顺序时，必须保持远端 release先于本地 cancel、旧 ingestion 先于 successor、unknown 不被 Running 清除，并添加对应竞态回归。

# 22. 一手源码索引

- Session 状态机：`internal/controller/session_controller.go`。
- Agent client/停止：`internal/controller/agent_client.go`。
- Policy 创建/接管：`internal/controller/policy_controller.go`。
- hash/代次/容器：`internal/controller/conversion.go`。
- Agent RPC：`internal/agent/rpc/service.go`、`coordinator.go`、`server.go`。
- 引擎：`internal/agent/composite.go`、`internal/agent/ebpf/`、`internal/agent/libpcap/`。
- 最终 drain：`internal/ingest/ingester.go`、`internal/storage/clickhouse/store.go`。
- 进程关闭：`cmd/kubecap-server/main.go`、`shutdown.go`、`cmd/kubecap-agent/main.go`、`shutdown.go`。
- TLS/升级/卸载：`internal/platformtls/manager.go`、`internal/cli/install.go`、`charts/kubecap/`。
- 验证：`tests/e2e/rollout_test.go`、`performance_test.go`、`.github/workflows/ci.yml`、`.superpowers/sdd/final-current-review.md`。

相关定义请交叉阅读[架构分册](./01-architecture-and-dataflow.md)、[资源分册](./02-kubernetes-resources.md)与[总技术规格](../technical-spec.md)。
