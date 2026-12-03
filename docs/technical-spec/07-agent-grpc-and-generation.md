---
title: Agent gRPC、capture generation 与受控终止
date: 2026-12-03
status: 当前实现（as-built）
scope: Agent proto 服务和全部线上字段、release 协商、start admission、generation coordinator/tombstone、Info/batch/Stats framing、drain、mTLS、Controller channels/reconnect 和 Session 状态映射
---

# Agent gRPC、capture generation 与受控终止

## 0. 范围与导航

本卷定义 Server Controller 与同节点 Agent 之间的当前线上协议和生命周期。产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`；本卷未新增测试执行证据。proto 字段编号、首 Info、终止 unknown 和 Stop acknowledgment 都是兼容边界，不能从理想化流程反推。

- 公共 Request/Event、默认值、模式和目标定位见[第 04 卷](./04-agent-target-and-mode.md)。
- eBPF 引擎事件来源见[第 05 卷](./05-ebpf-capture-engine.md)。
- libpcap 早期 Info 和子进程事件来源见[第 06 卷](./06-libpcap-capture-engine.md)。
- 完整 Session 公式、ingestion 和证据边界见[总技术规格](../technical-spec.md)。

## 1. 目的、范围、非目标和边界

### 1.1 目的

Agent RPC 层把任意采集引擎统一成以下合同：Capture 前用 GetInfo 协商真实二进制版本；同一 Session 的新 generation 串行替换旧代；流以 Info 开始，以有界 PacketBatch 和累计 Stats 传递；StopCapture 等待远端 handler 完整释放；发送失败和取消时显式核算未交付包。

### 1.2 非目标

- 不提供双向 streaming、客户端命令帧、跨 Agent 分布式锁、历史 gRPC replay 或断流 backfill。
- 不把 proto 注释中的 start deadline 实现为 pending 激活硬截止；当前只有入口准入检查。
- 不把 Agent 变成 Kubernetes 授权服务；Agent 不执行 TokenReview/SAR，也不识别终端用户。
- 不保证相同 release major 的任意版本都具有完整特性兼容，也不提供跨 major 降级。
- 不用 transportLossUnknown 换取数值上的“零损失”；该位表示无法证明完整交付。

### 1.3 调用方、被调用方与 owner

| 组件/owner | 责任 |
| --- | --- |
| `internal/controller/grpcAgentClient` | 建 mTLS、GetInfo/version gate、签发 startDeadline、发 Capture、验证首 Info 和包身份、提供 Stop handle |
| `internal/agent/rpc.Service` | GetInfo/StopCapture/Capture 的 gRPC 状态映射、proto 转换、引擎 goroutine、framing 和 finish |
| `streamCoordinator` | 每 Agent 进程、每 Session 的 latest/pending/active/completed 仲裁及有界 tombstones |
| `capture.Engine` | 实际运行 Composite/eBPF/libpcap；向容量 256 的 events channel 生产 |
| `SessionReconciler` | 持久化 generation、注册 Stop、消费 channels、写 phase/Ready/counters、退避重连和最终清理 |
| Ingester | 消费 Controller packets；持久化和最终 flush 不属于 Agent RPC 的 Sent 语义 |

### 1.4 输入与输出

| 方向 | 当前数据与确认边界 |
| --- | --- |
| Controller -> Agent | GetInfoRequest、StopCaptureRequest、带 start_deadline 的 CaptureRequest；mTLS 固定 URI 是调用者身份 |
| Agent -> Controller | GetInfoResponse；Capture 流首 Info、随后 PacketBatch/Stats；终止 gRPC status/error |
| Agent 内部 | coordinator 返回的可取消 context/release，Engine 返回的事件和错误 |
| Controller 内部输出 | AgentStream{Info,Packets,Stats,Err,Stop}、Session phase/Ready/counters/unknown |
| 确认边界 | Info 不是 libpcap readiness；Stats.Sent 不是远端确认；Stop 成功只证明 handler release；ClickHouse written 由 Ingester 另算 |

## 2. 精确 proto 服务和线上字段

唯一服务为 `kubecap.agent.v1.Agent`，proto package 与 go_package 分别为 `kubecap.agent.v1`、`github.com/kubenetworks/kubecap/api/agent/v1;agentv1`。

| RPC | 类型 | 请求 -> 响应 |
| --- | --- | --- |
| `GetInfo` | unary | `GetInfoRequest{}` -> `GetInfoResponse` |
| `StopCapture` | unary | `StopCaptureRequest` -> `StopCaptureResponse{}` |
| `Capture` | **server-stream only** | `CaptureRequest` -> `stream CaptureEvent` |

`proto_contract_test.go` 明确断言 Capture descriptor 的 ServerStreams=true、ClientStreams=false。生成代码为 `agent.pb.go` 和 `agent_grpc.pb.go`；字段编号不得重用。

### 2.1 GetInfoResponse 与 StopCaptureRequest

| 消息 | 编号 | proto 字段/类型 | 当前来源或规则 |
| --- | ---: | --- | --- |
| GetInfoResponse | 1 | `version string` | 链接进 Agent 二进制的版本 |
|  | 2 | `node string` | `NODE_NAME` |
|  | 3 | `kernel string` | trim 后 `uname -r`；命令错误被忽略 |
|  | 4 | `architecture string` | `runtime.GOARCH` |
|  | 5 | `btf bool` | `/sys/kernel/btf/vmlinux` 可 stat |
|  | 6 | `ebpf bool` | 当前直接等于 BTF 结果 |
|  | 7 | `libpcap bool` | tcpdump/nsenter/ip 三者 LookPath 成功 |
| StopCaptureRequest | 1 | `session_id string` | 非空 |
|  | 2 | `generation uint64` | 非零，且必须是该 Session 当前 latest |

GetInfoRequest 和 StopCaptureResponse 都是空消息。HostInfoProvider 错误映射为 `Unavailable`；静态能力的限制见第 04 卷。

### 2.2 CaptureRequest

| 编号 | proto 字段/类型 | 转换和运行规则 |
| ---: | --- | --- |
| 1 | `session_id string` | 通用层非空；eBPF 还要求 UUID |
| 2 | `generation uint64` | 非零；coordinator 严格代际仲裁 |
| 3 | `pod_uid string` | 原样透传，Agent 通用层不强制非空 |
| 4 | `container_id string` | 非空；locator 要求 runtime://64-lowercase-hex |
| 5 | `mode string` | 仅 auto/ebpf/libpcap；裸 RPC 空值不默认化 |
| 6 | `interface string` | eBPF 只兼容 any；裸 RPC 空值不默认化 |
| 7 | `Filter filter` | nil 等价空过滤；slice 转 Go 时复制 |
| 8 | `bpf_filter string` | 非空即 libpcapOnly |
| 9 | `snap_len uint32` | 0 或至少 64；eBPF 64..2048 |
| 10 | `max_packets_per_second uint64` | 非零 |
| 11 | `max_bytes_per_second uint64` | 非零 |
| 12 | `host_network bool` | true 一律拒绝 |
| 13 | `configuration_version string` | 原样透传；不改变引擎行为 |
| 14 | `google.protobuf.Timestamp start_deadline` | 必填；入口启动准入期限，不是 pending 激活硬截止 |

`Filter` 字段为 `protocols=1`、`source_cidrs=2`、`destination_cidrs=3`、`source_ports=4`、`destination_ports=5`。`PortRange` 为 `first=1,last=2`，两者 proto 类型均为 **uint32**；转换显式拒绝 nil、first=0、任一值>65535、first>last，再转 uint16。last=0 因 first>last 被拒绝。

Controller 在从 Go int 构造 proto snap_len 前另查负数和大于 MaxUint32。通用请求及过滤校验的完整规则见第 04 卷。

### 2.3 CaptureEvent oneof、PacketEvent 和 Stats

| 消息 | 编号 | 字段/类型 | 语义 |
| --- | ---: | --- | --- |
| CaptureEvent | 1 | `Info info` | oneof payload；首事件且全流只能一次 |
|  | 2 | `PacketBatch batch` | 含 repeated PacketEvent packets=1 |
|  | 3 | `Stats stats` | 累计引擎快照，可加 transport drop |
| Info | 1 | `mode string` | 实际模式 |
|  | 2 | `link_type uint32` | eBPF=1；libpcap 初始=0 |
|  | 3 | `host_interface string` | eBPF 宿主名；libpcap 请求接口 |
|  | 4 | `fallback_reason string` | auto 前置能力错误文本 |
| PacketEvent | 1 | `session_id string` | 必须等于当前 Capture 请求 |
|  | 2 | `generation uint64` | 必须等于当前 Capture 请求 |
|  | 3 | `sequence uint64` | 每代序号，可有洞 |
|  | 4 | `timestamp_ns int64` | Unix 纳秒 |
|  | 5 | `link_type uint32` | Controller 要求不超过 uint16 |
|  | 6 | `direction string` | unknown/ingress/egress 字符串 |
|  | 7 | `original_length uint32` | 原始线长 |
|  | 8 | `captured_bytes bytes` | proto 转换深拷贝 |
| Stats | 1..7 | `received,sent,rate_dropped,ring_buffer_dropped,queue_dropped,packet_rate_dropped,byte_rate_dropped` | 全部 uint64，编号与列出顺序一致 |

proto JSON 中 uint64/int64 按规范编码为字符串。一个合法 CaptureRequest 示例为：

```json
{
  "sessionId":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51",
  "generation":"1",
  "podUid":"b58a43d3-0ed4-4e7e-a5a0-cd272a1c55e5",
  "containerId":"containerd://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "mode":"auto",
  "interface":"any",
  "filter":{"protocols":["tcp"]},
  "snapLen":2048,
  "maxPacketsPerSecond":"1000",
  "maxBytesPerSecond":"1048576",
  "configurationVersion":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "startDeadline":"2026-12-02T00:05:00Z"
}
```

对应线上包事件的 proto JSON 形状为：

```json
{"batch":{"packets":[{"sessionId":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","generation":"1","sequence":"1","timestampNs":"1796169600000000000","linkType":1,"direction":"ingress","originalLength":4,"capturedBytes":"AAEC"}]}}
```

`configurationVersion` 来自完整默认化 Policy spec 的 SHA-256；`storeRaw` 参与该 hash，但不是 CaptureRequest 字段。

## 3. release 来源与 Capture 前兼容协商

### 3.1 真实二进制版本

`buildinfo.Version` 默认为 `dev`，`LinkedVersion()` 只返回链接值，不读 `KUBECAP_VERSION` 等环境变量。Server/Agent Dockerfile 要求非空 build arg `KUBECAP_VERSION`，通过 `-ldflags -X` 注入；`make build-images` 从 Chart appVersion（当前 0.1.0）取同一值。`hack/release-version.sh` 拒绝空值和 dev，而普通本地 Go 构建仍是显式 dev。

因此独立 image tags、latest 或部署环境不能把实际二进制重标为另一版本。Agent GetInfo 报告链接值；Controller NewAgentClient 的 Version 为空时才回退 dev。

### 3.2 当前兼容算法

Controller 每次 Capture 前在同一连接调用 GetInfo，再执行：

```text
若 serverVersion 或 agentVersion 为空：不兼容
若两字符串完全相同：兼容                 // 包括 dev==dev
否则双方分别：
  trim 首尾空白
  去掉至多一个小写前导 v
  必须含 "."，且 dot 前 major 非空、全为十进制数字
双方 major 字符串相等才兼容
否则返回 AgentCompatibilityError，不调用 Capture
```

这不是完整 SemVer：不验证 minor/patch 内容、不规定最低 minor、不归一化 major 前导零。跨 major 失败使 Session `Degraded/AgentIncompatible` 并进入重连流程，不是 Helm install 失败。GetInfo/建连失败发生在 Capture 发出前，不走 post-issuance unknown 规则。

## 4. Capture 启动顺序与 start admission deadline

### 4.1 Agent 入口顺序

```text
Capture(req,stream)
  1. req == nil -> InvalidArgument
  2. validateCaptureStartDeadline(req.start_deadline, coordinator.now())
  3. RequestFromProto：mode、字段、端口、通用 ValidateRequest
  4. coordinator.start(stream.Context,session,generation)
  5. 创建容量 256 events、派生 engine context，启动 Engine.Run goroutine
  6. 执行首 Info、组包、Stats、取消和 finish
  7. deferred release()：清 active、写 completedAt、发布 done
```

deadline 在 proto 转换和 coordinator 状态变化之前检查，所以过期请求不会分配 tombstone，也不会启动引擎。

### 4.2 时间规则

Controller 在 GetInfo 成功后以本地 `time.Now()+5min` 构造 startDeadline。Agent 使用自己的当前时间：

| 条件 | 结果 |
| --- | --- |
| nil | `InvalidArgument: capture start deadline is required` |
| Timestamp.CheckValid 失败 | InvalidArgument |
| `deadline <= agentNow` | `DeadlineExceeded: capture start deadline has expired` |
| `deadline > agentNow+10min` | InvalidArgument，超过 ten-minute clock-skew bound |
| 恰好 agentNow+10min | 接受 |
| 恰好 agentNow | 已过期 |

5 分钟 TTL 与 10 分钟未来上界配合延迟 RPC 和 10 分钟 tombstone，允许两端约 5 分钟时钟偏差的设计目标。它要求部署者维持合理时钟同步，但不是 RPC 整体 timeout。

### 4.3 当前合同偏差

检查只在进入 coordinator 前执行一次。pending context 继承 stream parent，不从 Timestamp 派生 deadline；合法请求等待前任清理超过 startDeadline 后，只要 stream 仍存活，仍可激活。现有测试覆盖入口已过期和 tombstone 回收后的延迟 RPC，没有覆盖 pending 等待期间到期。

因此当前准确术语是 **start admission deadline**。若后续要求 proto 注释的强激活语义，必须修改 pending context/状态机并增加“等待中过期”的回归，不能只改错误文案。

## 5. generation coordinator：pending、active、Stop 和 tombstones

### 5.1 每 Session 数据结构

```text
sessionGeneration {
  latest      uint64             // 已宣布的最大 generation
  active      *activeGeneration  // 已获准运行、拥有 release/done
  pending     *activeGeneration  // 已宣布、等待前任完整 release
  completedAt time.Time          // 无 active/pending 后的 tombstone 起点
}
activeGeneration {
  generation uint64
  cancel     context.CancelFunc
  done       chan struct{}
}
```

一个 `streamCoordinator` 属于一个 Agent Service，使用一把 mutex 线性化 start/stop/reclaim；它仲裁所有模式，不是 eBPF 专属。Controller 永不复用 UUID 是保留期之外的必要长期约定。

### 5.2 正常和竞争状态机

```text
不存在
  -> latest=N,pending=N
  -> 无 active：active=N,pending=nil
  -> Capture handler deferred release：active=nil,completedAt=now
  -> completed/tombstone(latest=N)

active(N) + 新 generation N+1
  -> latest=N+1,pending=N+1
  -> cancel active(N)
  -> 等 active(N).done                 // 整个旧 Capture handler release
  -> active=N+1,pending=nil
  -> release 后 completed(N+1)
```

关键规则：

1. 首次 pending 登记前后都检查 parent/pending context，取消竞争不会永久留下空状态。
2. `generation<=latest` 永远 stale，即使之前已 completed；相等代不能复活。
3. 保留期内更大 generation 可以替代 completed generation。
4. pending 取消 active 后必须等 active.done；done 只在整个 Capture handler 的 deferred release 关闭。
5. 若 G3 在 G2 pending 时到来，latest=3；G2 因不再最新或 pending 指针不符而放弃，G3 等原 active。
6. pending 在激活前取消会 abandon、cancel、关闭其 done；若原 active 仍在，清理保留给原 active release。
7. release 用 sync.Once，先 cancel active，再在锁内清 active、写 completedAt、close(done)；等待者不会与尚未 release 的 handler 并行。
8. Stop 与激活在同一 mutex 下线性化：Stop 要么看到 pending 并阻止激活，要么看到 active 并等 release。

### 5.3 StopCapture 的精确语义

请求 nil、SessionID 空或 generation=0 为 InvalidArgument。其他状态如下：

| 当前状态 | Stop 行为 |
| --- | --- |
| Session 不存在，或 request generation>latest | `FailedPrecondition: capture generation N is not active`；不分配历史 |
| generation<latest | FailedPrecondition，报告 stale 和 latest |
| generation==latest，pending 存在 | cancel pending，阻止之后激活 |
| generation==latest，active 存在 | cancel active |
| 同时有 pending successor 和 active predecessor | 两者都 cancel，并依次等 pending.done、active.done |
| 最新 completed tombstone，无 active/pending | 直接成功，无 channel 可等 |
| 等 done 时 Stop ctx 结束 | 返回该 ctx 的 Canceled/DeadlineExceeded |

成功响应表示相关 Capture handler 已释放，不只是“已发出 cancel”。Stop 本身不删除 tombstone，也不允许旧代复活。

### 5.4 Tombstone 保留和容量

| 参数/规则 | 当前行为 |
| --- | --- |
| 默认 retention | 10 分钟 |
| 默认 capacity | 4096 个 Session records，含 active/pending/completed 状态 map |
| reclaim 时机 | 每次 coordinator.start 在锁内扫描 |
| 到期比较 | `now >= completedAt+retention` |
| 不回收 | active、pending 或 completedAt 为零的记录 |
| 墙钟倒退 | 只延长保留，不提前过期 |
| 容量满 + 新 Session ID | `ResourceExhausted`，不逐出未到期记录 |
| 容量满 + 已存在 ID 的更新代 | 可继续，不新增 Session record |
| Stop | 不分配历史，也不执行 start 的回收流程 |

tombstone 是 Agent 进程内存，不是永久数据库。过期或 Agent 重启后无法识别旧 Session/generation；长期防重放依赖 Controller 的 Session UUID 单次使用，不能把该协调器当成跨 Agent 分布式锁。

## 6. Info 协议、256/10ms/3MiB framing

### 6.1 首 Info 和事件合法性

Agent 为每次 Capture 创建容量 256 的 `chan capture.Event`，Engine goroutine 返回时关闭它。RPC 强制：

- 第一个事件必须 `Info!=nil && Packet==nil && Stats==nil`；Packet、Stats、空事件先行或 Info+Packet 同现均为 Internal。
- 引擎正常结束但未发 Info 为 `Internal: capture engine completed without initial Info`。
- Info 必须 `stream.Send` 成功后，才接受后续 Packet/Stats。
- 重复 Info 为 Internal。
- 当前实现中，Info 后完全空的内部 `capture.Event{}` 被 switch 忽略；外部 Controller 收到空 protobuf event 则会报协议错误。

libpcap 的 Info 可以早于 FindPID/Start/global header且 linkType=0；RPC 的首 Info 规则不增加 readiness 保证。eBPF Info 则在 TC attach 后发送。

### 6.2 PacketBatch 算法

| 常量/规则 | 当前值 |
| --- | --- |
| 每批包数 | 最多 256 |
| 部分批 flush ticker | 默认 10ms；内部非正测试值回退默认 |
| 单序列化 CaptureEvent 应用层上限 | 默认 3 MiB=`3*1024*1024` |
| Stats 到达 | 先 flush 已持有 PacketBatch，再发送 Stats |
| 正常结束 | finish 在可发送时最后 flush |
| gRPC 自定义 MaxSend/RecvMsgSize | 未设置，仍受 gRPC 默认限制，包括默认 4 MiB receive limit |

每包大小不是只算 captured bytes，而是构造“只含该包的完整 CaptureEvent”后调用 `proto.Size`。`batchBytes` 是这些 singleton 大小之和，相对实际多包消息是保守估计。

```text
若 singletonSize > maxEventBytes：
  先 flush 当前 batch
  transportDropped += 1
  不发送该包，也不因单包超限必然终止 RPC
否则：
  若 batch 非空且 batchBytes+singletonSize > 上限：先 flush
  append 包，batchBytes += singletonSize
  若 len(batch)==256 或 batchBytes==上限：立即 flush
```

恰好等于上限允许并立即 flush。Info 和 Stats 不经过该 3 MiB batch 限制。`stream_review_test.go` 还用 100 个 65535 字节包验证默认 4 MiB receive limit 下每批可接收。

PacketToProto 深拷贝 captured bytes。Agent RPC 本身不在这里重新核对每包 Session/generation；Controller 消费时必须拒绝不匹配，见第 8 节。

## 7. 终止 drain、unknown delivery 与 gRPC 状态

### 7.1 finish 的精确顺序

```text
finish(sendErr):
  cancel engine
  canSend = (sendErr==nil && stream.Context.Err()==nil)
  discarded=0
  若 !canSend：
    当前未发送 batch 的全部长度加入 discarded 和 transportDropped
    清空 batch
  持续 range events 直到 channel 关闭：
    若 Packet 且 !canSend：discarded++，transportDropped++
    若 Stats：保存为 latestEngineStats       // 即使不能发送也保留最后值
  等 Engine.Run 返回 engineErr
  若 canSend：尝试最后 flush
    flush 失败：记录 sendErr、canSend=false
                当前 batch 加入 discarded/transportDropped
  terminalStats = latestEngineStats
  terminalStats.QueueDropped += transportDropped
  若 canSend && seenInfo && (有引擎 Stats 或 transportDropped>0)
     且 terminalStats 与上次已发 Stats 不同：
       尝试发送最终 Stats
  计算 captureTerminalError(streamCtx,sendErr,engineErr)
  若是 coordinator 取消、stream 仍可发送、engineErr 只含 cancellation：
       改为 canonical Canceled/DeadlineExceeded + 精确 context 文本
  若 discarded>0：
       保留状态码，追加 transport delivery unknown (discarded=N)
```

`transportDropped` 同时包含单包 oversize 和无法发送时 discarded 的包；`discarded` 只表示后一种不可判定交付。QueueDropped 因而可合并 eBPF 内部 queue、RPC oversize 和 transport drop。Stats.Sent 不回减，仍是引擎成功写输出 channel 的数量。

发送失败/stream 结束时仍 drain 到 events 关闭并等引擎返回；不能只 cancel 后立即从 Capture 返回。最终 Stats 发送本身失败会保留 send error，但 Stats 不折算为 Packet discarded。

### 7.2 captureTerminalError 与取消分类

| 场景 | 当前状态/文本 |
| --- | --- |
| Capture nil、请求/端口/Timestamp 非法 | InvalidArgument |
| start deadline 已过期 | DeadlineExceeded |
| stale/equal generation | FailedPrecondition |
| 新 ID 遇到 history capacity 满 | ResourceExhausted |
| stream 自身取消/超时 | 对应 Canceled/DeadlineExceeded |
| 引擎普通错误 | Internal，保留引擎文本 |
| 引擎自行返回 cancellation，stream/coordinator 未取消 | Internal，不伪装成受控停止 |
| send error | 保留 send 的原状态码 |
| send error + 非取消 engine/cleanup error | 以 send 状态码返回 joined 文本 |
| stream 取消 + cancellation-only engine error | 以 stream 的取消类型规范化 |
| coordinator 取消 + stream 可发送 + cancellation-only engine | canonical `context canceled` 或 `context deadline exceeded` |
| discarded>0 | 原状态码并追加 unknown 文本；controlled stop 也可成为带 unknown 的 Canceled |

`cancellationOnly` 递归检查 joined/wrapped 错误链。join 了 detach、cleanup 或其他真实故障时不属于 clean cancellation。

## 8. Controller 客户端、channels 和 pre-Info Stop

### 8.1 Capture 调用顺序

`grpcAgentClient.Capture` 执行：

1. 通用 ValidateRequest、snapLen uint32 范围、PodIP 非空。
2. 创建派生 streamContext 和到 `PodIP:port` 的 mTLS grpc.ClientConn。
3. GetInfo，检查 release compatibility。
4. 以 now+5min 构造 CaptureRequest。
5. 创建 `sync.Once` Stop closure，并在 Capture RPC **发出前**调用首个非 nil registrar。
6. 发 Capture，阻塞 Recv 首事件；要求非 nil 且 Info 非 nil。
7. 首 Info 合法后创建 channels 并启动 pumpAgentStream。

GetInfo 没有客户端独立固定秒数 timeout，使用调用方 context；startDeadline 不是 GetInfo 或首 Info 的计时器。

### 8.2 Stop handle 的顺序与 pre-Info 失败

Stop closure 只执行一次：

```text
在独立的新 mTLS 连接调用 StopCapture(session,generation)
等待 Agent 对 pending/active handler 的 release acknowledgment
无论远端成功失败：
  cancel 本地 Capture streamContext
  close 原 Capture connection
返回第一次 Stop 的结果
```

一般 Controller 停止给 Stop 独立 10 秒 context。Capture RPC 发出后，首 Info Recv/协议失败会先通过同一 handle 尝试最多 10 秒 Stop，再返回带 Stop handle 的错误；reconciler 对这类 post-issuance 失败**无条件** latch transportLossUnknown，即使 Stop 成功，因为 pre-Info 排队包是否完整交付无法证明。

Capture 尚未发出的 Validate/GetInfo/version 失败没有 post-issuance Stop handle，不走该 unknown 规则。Stop 失败也会置 unknown，但绝不跳过本地 cancel、connection close 和 ingestion final flush。

### 8.3 Controller channels 与协议验证

| channel | 容量 | 生产/关闭语义 |
| --- | ---: | --- |
| `Packets` | 256 | pump 成功写入后才交 ingestion；写可阻塞或随 ctx 取消 |
| `Stats` | 16 | 累计 Stats 值；写可阻塞或随 ctx 取消 |
| `Err` | 1 | 最多一个非 nil terminal error，随后关闭 |

pump defer 顺序为 cancel、关闭原 connection、按需发送 terminalErr、关闭 packets/stats/errors channels。仅当无既有 terminalErr、ctx 未取消且 connection.Close 失败时，close error 才成为 terminal error。

首 Info 后的验证包括：

- 重复 Info、nil event、nil batch、nil packet、nil Stats、无 payload均为协议错误。
- 每个 Packet 的 SessionID 和 generation 必须等于当前请求。
- Packet.linkType>MaxUint16 被拒绝；Packet.Data 深拷贝。
- timestamp 转 `time.Unix(0,timestampNs).UTC()`，direction 原样转公共 Direction。
- Recv 返回普通 `io.EOF` 时不生成 terminal error；其他真实 RPC 错误保留，即使本地取消同时发生。
- 若本地 ctx 已取消且 Recv 是 EOF/Canceled/DeadlineExceeded，只有 `expectedAgentCancellation` 通过才把它归为 ctx.Err。

**当前不对称边界**：Controller 对 Packet.linkType 做范围检查，但 `infoFromProto` 对 Info.link_type 直接 `uint16(...)`，没有同样的溢出拒绝。后续若把 Info link type 作为严格协议值，必须补范围检查和回归；当前不能声称所有 Info 字段都经过完整范围验证。

### 8.4 受控取消的客户端判定

`expectedAgentCancellation` 仅在以下情况为 true：

1. 错误链递归地只含 context.Canceled/DeadlineExceeded；或
2. gRPC code 为 Canceled/DeadlineExceeded，且 message 精确等于 `context canceled` 或 `context deadline exceeded`。

任何包含 `transport delivery unknown` 的错误都直接不是 expected。真实 Unavailable/Internal、非 canonical Canceled、join cleanup failure、Stop 未确认和 post-issuance pre-Info 失败均不被成功停止抹去。

普通 Info 后 clean EOF 当前只导致 `AgentStreamEnded` 和无 backfill 重连，不因 EOF 本身置 unknown。生产引擎通常不主动 nil 结束：libpcap 把正常 tcpdump 退出转为错误，eBPF 持续运行到取消或错误；但协议层 clean EOF 路径确实存在。

## 9. Controller reconnect、generation 持久化和 Session 状态

### 9.1 重连退避和顺序

生产默认 minimum=250ms、maximum=5s。内部配置 max<min 时先回默认 max，若仍小于 min 则 max=min。第 attempt 次：

```text
base = min(maximum, minimum * 2^attempt)   // 循环实现避免无界整数指数运算
jitterRange = base/2
delay = base-jitterRange + 均匀随机[0,jitterRange]
即 delay ∈ [base-base/2, base]，可取消 timer
```

同一 run 的 attempt 持续累计，不因一次 Running 显式重置。只有旧 stream、Err/Stats/Packets channels 和 ingestion 完全结束后才持久化新 generation 并重连；不回放旧 gRPC 流。

Session controller 配置 `MaxConcurrentReconciles=1`，另以 `reconcileMu` 串行 Reconcile 与 stopAll；`runs/pending` map 由 reconciler 的 `mu` 保护，单个 run 的 stop、hash、Stats、stopping 和 unknownLoss 由 `run.mu` 保护。stopAll 在持有全局串行语义后对不同 run 并行执行 Stop；每个 run 自身仍先远端 drain再本地取消。run context 使用 `context.WithoutCancel(root)`，避免 manager root 取消抢在 StopCapture acknowledgment 之前。

外层 Reconcile 的 NoRunningContainer、AgentUnavailable、PolicyDeleted 使用 2 秒 RequeueAfter；已建立 runCapture 循环使用上述 jittered reconnect。run 内无容器/无 Agent 在 reconnect=false 时为 Pending，建立过代次后可 Degraded；PolicyDeleted 为 Pending但仍走 reconnect sleep。

### 9.2 generation 持久化意图

annotations 为 `kubecap.io/config-hash` 和 `kubecap.io/config-generation`，status.generation 是已完成 status persistence 的代。令 `P=status.generation`，`R` 为 annotation 中有效且大于 P 的 generation：

```text
hash 改变：               G = R（存在时），否则 P+1
hash 不变且 reconnect：    G = R（存在时），否则 P+1
hash 不变且非 reconnect：  G = R（存在时），否则 P
初始正常状态：             P=0、hash annotation 空，因此 G=1
```

先 ordinary Update 写 annotations，再 Status().Update 写 G；两步成功前不调用 Agent。metadata 成功/status 失败后的重试复用 R，不额外跳代。SessionID 缺失时生成新 UUID；配置 hash 包含完整默认化 spec。

### 9.3 phase、Ready 和 reason 映射

`Ready=True` 当且仅当 phase=Running；其他 phase 全为 False。condition.observedGeneration 是 Kubernetes metadata.generation，不是 capture generation。可信首 Info 后才写 Running/CaptureRunning，captureMode/fallbackReason 来自 Info；旧 mode/fallback 可在 Pending/Degraded 保留。

| Phase | Reason | 当前触发 |
| --- | --- | --- |
| Pending | SessionPending | 初始化、等待条件 |
| Pending | PolicyDeleted | 等替代 Policy；外层先 stop 并 2 秒 requeue，run 内走 reconnect sleep |
| Pending/部分 run 路径 | NoRunningContainer | 无 Running 普通容器/ContainerID |
| Pending 或 Degraded | AgentUnavailable | 初次 Pending；建立过流后的 run 可 Degraded |
| Pending | CaptureStarting | generation 已持久化，正在连接 |
| Running | CaptureRunning | 收到可信首 Info |
| Degraded | KubernetesReadFailed | run 内 K8s 对象一般读取错误 |
| Degraded | GenerationUpdateFailed | 重连时 generation 持久化失败 |
| Degraded | AgentStreamFailed | Capture/首 Info 等启动失败 |
| Degraded | AgentIncompatible | release major 不兼容，Capture 未发出 |
| Degraded | IngestionQueueFull | ingestion queue drop 回调 |
| Degraded | IngestionFailed | 非取消 ingestion/write 错误，随后重连新代 |
| Degraded | AgentStreamEnded | 普通 EOF/无 terminal error，且无 unknown |
| Degraded | AgentTransportLossUnknown | unknown bit 已置位，message 明示不可判定 |
| Completed | PodDeleted | 外层 Reconcile 发现 Pod 不存在 |
| Completed | TargetDeleted | run 循环发现 Pod 不存在 |
| Completed | PodReplaced | 同名 Pod 已换 UID |
| Failed | PodIdentityChanged | UID 空或 node 改变 |
| Failed | HostNetworkUnsupported | hostNetwork 目标 |
| Failed | InvalidConfiguration | 请求/过滤/模式组合无效 |

Completed 永不重启；同 hash 的配置类 Failed 不重启，hash 改变可解除 InvalidConfiguration/HostNetworkUnsupported/PodIdentityChanged 的终态锁。`WorkloadMismatch` 被 terminal recognizer 列出，但当前没有产生该 reason 的分支。

### 9.4 unknown 与计数投影

`transportLossUnknown` 是 run 和 Session 的粘滞 bit：重连、恢复 Running、新 generation 都不清除。非 expected terminal error 在 consumeGeneration 收到时立即 latch；post-issuance pre-Info 失败和 Stop 失败也 latch。

当前代有 Agent Stats `A`、Ingester snapshot `I` 时：

```text
agentDropped    = A.RateDropped + A.RingBufferDropped + A.QueueDropped
currentReceived = I.Received + agentDropped
若 A.Received > currentReceived：currentReceived = A.Received
currentWritten  = I.Persisted
currentDropped  = I.Dropped + agentDropped
Session totals  = 前代 finalized + 当前代
```

PacketRateDropped/ByteRateDropped 不再次相加，Agent.Sent 不进入 Written。`Received=Written+Dropped` 不是 Controller 层不变量；active counters主要在 Stats、phase 变化和显式 Reconcile 时写 status，不是每批同步。

## 10. 固定 URI mTLS 与 delegated authorization

### 10.1 身份、链和用途

| 对端 | 精确 URI SAN | CN | EKU/验证 |
| --- | --- | --- | --- |
| Agent 服务端证书 | `spiffe://kubecap/agent` | `kubecap-agent` | ServerAuth |
| Server 客户端证书 | `spiffe://kubecap/server` | `kubecap-server` | ClientAuth |

`VerifyURI` 要求 verified leaf 非 nil，且 URI SAN 中存在精确字符串；允许还有其他 URI，但相似 URI 不匹配。TLS 最低版本均为 1.2。

Agent NewServer 从 `TLS_DIR` 默认 `/etc/kubecap/tls` 读取 `ca.crt,tls.crt,tls.key`，设置 `ClientAuth=RequireAndVerifyClientCert`，再对 verified leaf 要求 ServerURI。Controller 从 CA/client cert/key 建 roots 和 client certificate。

Controller 虽设置 `InsecureSkipVerify=true`，但其回调手动解析 raw certificates、构造 intermediate pool、执行 Roots+ServerAuth 链验证，并要求 AgentURI；动态 Pod IP 故意不作为证书身份。不能把这个字段理解为跳过安全验证。StopCapture 使用独立新 mTLS 连接，避免依赖即将取消的 Capture 连接。

### 10.2 授权边界

Agent 只验证调用者持有共享的 Server client credential 和固定 URI。它不把请求用户、namespace、Policy 与 `pod_uid/container_id` 做 SAR 或授权关联；Server 是唯一策略执行点。

该 client credential 泄露会使网络可达的持有者可冒用 Server 调用 Agent，在 Agent 主机权限范围内跨目标 namespace 采集，而不只影响原用户 namespace。hostNetwork Agent 的 NetworkPolicy 还取决于 CNI，因此 mTLS Secret 保护和固定身份是必须保留的最后边界。

证书签发/续期默认 leaf 90 天、CA 10×365 天、到期前 30 天开始更新，CA rotation 为 stable→trust→leaves→stable；运行中的 TLS config不热加载，依靠 rollout。真实集群 CA rotation 当前 NOT VERIFIED。

## 11. 配置、资源预算与可观测性

### 11.1 常量和可配置性

| 项 | 当前值/配置方式 |
| --- | --- |
| Agent listen | `--listen=:9443` |
| Controller Agent port | 默认 9443；0 回默认，合法 1..65535；生产由 AGENT_PORT |
| Agent TLS_DIR | 默认 `/etc/kubecap/tls` |
| Capture start TTL / 最大未来 | 固定 5min / 10min |
| Tombstone | 固定默认 10min、4096 Session；内部测试可注入，生产无 env |
| RPC engine events | 256 events |
| PacketBatch | 256 packets、10ms partial flush、默认 3 MiB serialized event |
| gRPC message limits | 未自定义；默认 receive 4 MiB 等库约束仍适用 |
| Controller packets/stats/Err | 256 / 16 / 1 |
| 两端周期 Stats | 引擎默认 5 秒；终止写预算 10 秒 |
| Controller Stop | 独立连接，调用方 10 秒 context |
| Reconnect | 默认 250ms..5s、向下 50% jitter；内部字段可注入，生产无独立 env |
| Coordinated ingestion final flush | 生产 10 秒；最后 pumpDone 无独立额外 timeout |
| Agent 进程关闭 | GracefulStop 与 eBPF Close 共享总 10 秒 |
| TLS | 最低 1.2，固定 URI 身份 |

### 11.2 当前生产指标边界

- Controller 只有实际写 `Packets` channel 后才调用 AgentPackets；mode label使用**请求的 request.Mode**，所以 auto 回退可记为 auto，而非 Info 的实际 libpcap。
- AgentDropped 对相邻 Stats 做非负 delta；计数回退时 delta=0。reason 为 rate、ring_buffer、queue、rate_packet、rate_byte。
- 当前 metrics allowlist 不含 rate_packet/rate_byte，二者都归入 `kubecap_packets_dropped_total{reason="other"}`；不要查询不存在的细分 label。
- `SetActiveCaptures`、`AgentReconnect`、`AgentFallback`、`TCPDumpExit` 没有生产调用，相关声明指标不反映生产事件；缺失时间序列不能解释为零。
- Session/Stats/audit 不包含 bearer token、证书私钥、raw bytes 或 payload labels。原始包内容的授权和脱敏在 Server API，不在 gRPC 层。

## 12. 端到端示例

### 12.1 配置变化的安全 rollover

```text
Controller/Reconciler          Agent coordinator/engine           Ingester
  | 发现 hash(G1)->hash(G2)                 |                         |
  | StopCapture(S,G1)，独立 mTLS            |                         |
  |---------------------------------------->| cancel pending/active   |
  |                                         | engine final Stats/cleanup
  |                                         | handler release/done    |
  |<-------------------- Stop 成功 ----------|                         |
  | cancel 本地 Capture，关闭旧连接           |                         |
  |------------------------------------------------ final flush ----->|
  | 等旧 run.done，合并 G1 counters          |                         |
  | Update annotations(hash,G2)，再写 status.generation=2              |
  | GetInfo/version，再 Capture(S,G2,deadline=now+5min)                 |
  |---------------------------------------->| G2>G1，准入并完成 pending->active
  |<-------------------- 首 Info ------------|                         |
  | Running/CaptureRunning，包键改用 (S,2,seq)                          |
```

若远端 Stop 失败，Controller 仍做本地取消和最终 flush，但置 unknown；若 G1 cleanup 未 release，G2 不会并行启动。storeRaw=false 也参与 hash，虽不下发 Agent仍触发 rollover。

### 12.2 pre-Info 删除目标

```text
Capture RPC 已发出，首 Info Recv 阻塞
  -> 另一 Reconcile 发现 Pod 删除
  -> 已注册的 Stop handle 可被调用，不存在“等 Info 才能 Stop”的窗口
  -> Agent cancel pending/active，等 handler release
  -> Controller 才 cancel 本地 Capture 并做 ingestion final flush
  -> Session Completed，同时 transportLossUnknown=true
```

这里 unknown 是保守语义：即使远端 Stop 成功，也不能证明 Capture 发出后、可信 Info 前已排队的包全部交付。

## 13. 测试、CI、Kind 与性能证据

### 13.1 unit、bufconn 和真实 mTLS 回归

| 文件 | 代表性场景 |
| --- | --- |
| `internal/agent/rpc/conversion_test.go` | 全字段复制、nil/0/溢出/逆序端口、Packet bytes 不别名、Info/Stats 字段 |
| `proto_contract_test.go` | Capture 是 server-stream 而非 client/bidi stream |
| `service_test.go` | GetInfo 和 Unavailable、非法请求不启动引擎、首 Info、256 batch、10ms flush、顺序、取消和状态码 |
| 同上 | engine 自发 cancellation=Internal、stream 取消规范化、真实 cleanup error 保留、send failure 等完整清理 |
| 同上 TLS 用例 | 固定 ServerURI/AgentURI、错误或缺失 URI、无 client certificate |
| `coordinator_test.go` | stale/equal、pending successor Stop、取消不复活、并发容量、时钟倒退、tombstone 到期、延迟 deadline、ResourceExhausted |
| `stream_review_test.go` | libpcap→libpcap 与 eBPF→libpcap 串行、精确 3 MiB 边界、单包 oversize、discarded unknown、Stop acknowledgment、默认 4 MiB receive |
| `internal/controller/session_controller_test.go` | 真实 mTLS Info/包/Stats、version gate、包身份、pre-Info 协议、Stop remote acknowledgment、snapLen 溢出 |
| `internal/controller/lifecycle_review_test.go` | pre-Info Stop、发送失败、受控停止保留真实错误、unknown 跨重连粘滞、远端 drain 先于本地取消 |
| `cmd/kubecap-agent/main_test.go` | eBPF Close 纳入 Agent 总 10 秒关闭期限 |

bufconn/direct stream 测试属于 Go unit 范围，不是独立 Kind 证明；真实 mTLS handshake 单测也不等于真实集群 CA rotation。

### 13.2 Kind 和 CI

- rollout/Agent restart 用例验证新 UID 新 Session、同 Session 重连 generation 推进、旧流结束后恢复、TC 数量不增加。
- auto fallback、强制 libpcap、hostNetwork、RBAC、HTTPS forwarding 和 mixed-link export 覆盖实际 RPC 两端及状态。
- GitHub Actions run `46926038596` 在 `3d9b72e` 的四个 job按共同证据基线均 SUCCESS：unit/race/vet、ClickHouse integration、Web、三节点 Kind functional/security。
- CI 不运行 30 分钟 acceptance、90 秒 overload、kernel matrix 或 Wireshark。可选 `web/src/api.test.mjs` 仍 RED，与 Agent RPC 无直接关系，但不能据此宣称所有 Web 测试通过。

### 13.3 独立性能证据

最终 acceptance 的 10 个显式 eBPF Session 保持 ID/phase/generation 稳定，livePackets 和 ClickHouseAcceptedDelta 均为 **8,911,340**，live gap/read error/future-dated/internal queue drop 均为 0，live p95=511.616751ms，max Server RSS=160,579,584 bytes。

最终 overload 总 drops=31,069，其中 Agent queue=1,702、ingest queue=260、ingest write=29,107；outage drop delta=29,367，恢复后每 Session Written 增长且 query-visible。该结果证明有界降级和对账，不证明无丢失；overload 没有 live recorder，零 live 字段不是 live-overload 证据。两次均来自独立 Kind，不是上述 CI job。

**NOT VERIFIED**：Linux 5.8/5.15/6.1/6.6 × amd64/arm64 八行、Wireshark GUI/CLI、真实 uninstall、真实 CA rotation、其他 CNI/内核/构建组合均不能由上述结果推断通过。完整子项目 A completion evidence 仍 NOT VERIFIED。

## 14. 已知限制与所需后续修正

1. **deadline 仅为准入**：pending 等待期不再次到期。若要求激活硬截止，后续必须把 deadline 接入 pending 状态并添加等待中过期测试。
2. **tombstone 非永久/非分布式**：10 分钟和 4096 容量只提供进程内 replay shield；Agent 重启或过期后依赖 UUID 永不重用，不能跨 Agent 仲裁同 Session。
3. **clean EOF unknown 边界**：Info 后普通 EOF 只 AgentStreamEnded，不自动置 unknown。后续需明确是否把意外 EOF 纳入 unknown并补测试；当前不能宣称所有非受控结束都置位。
4. **Info link_type 校验不对称**：Packet 有 uint16 上限检查，Info 直接转换。若该字段进入严格兼容性判断，需补范围拒绝。
5. **release gate 仅 major**：同 major 即兼容，不校验完整 SemVer或最低 minor；镜像 tag 仍需发布流程保证一致。
6. **pre-Info unknown 是保守上界**：成功 Stop 也不能清零；它可能包含实际无包损失的情形，但不能为追求漂亮计数而改成已知零。
7. **无 backfill/replay**：重连总是新 generation，断连窗口不重放；浏览器需通过新代和 HTTP reconciliation 查询已持久化数据。
8. **libpcap 首 Info 不代表 ready**：RPC 首 Info 合法性不能弥补引擎 readiness 边界，详见第 06 卷。
9. **Stop 有调用方期限，引擎等待需配合**：Stop 等 handler release；Agent/libpcap/eBPF 必须响应取消。进程关闭有共享 10 秒预算，但不构成任意自定义 Engine 的可终止证明。
10. **可观测性缺口**：reconnect/fallback/tcpdump exit 等声明指标未接线，packet/byte 细分归入 other；后续接线必须同步生产路径测试，不能只修改单测渲染。
11. **共享 credential 的跨 namespace 风险**：Agent 无终端用户授权上下文，Server 和 mTLS Secret 是整个节点采集权限的关键边界；不能把 namespace SAR 当成 Agent 侧重复存在。
12. **最终 ingestion 等待边界**：FinalFlushTimeout 限制写 context，但最后 pumpDone 无独立额外 deadline；生产依赖 Agent channels 正常关闭，详见总规格。

## 15. 源码索引

- 线上定义：`api/agent/v1/agent.proto`、`agent.pb.go`、`agent_grpc.pb.go`。
- Agent 服务与 framing：`internal/agent/rpc/service.go`、`conversion.go`。
- 代际和停止：`internal/agent/rpc/coordinator.go`。
- mTLS：`internal/agent/rpc/server.go`、`internal/controller/agent_client.go`、`internal/platformtls/manager.go`。
- Controller 生命周期：`internal/controller/session_controller.go`、`conversion.go`。
- 版本：`internal/buildinfo/version.go`、`build/Dockerfile.server`、`build/Dockerfile.agent`、`Makefile`。
- Agent 进程：`cmd/kubecap-agent/main.go`、`shutdown.go`。
- 测试：`internal/agent/rpc/*_test.go`、`internal/controller/session_controller_test.go`、`lifecycle_review_test.go`、`tests/e2e/rollout_test.go`。
- 相邻合同：[公共模式与定位](./04-agent-target-and-mode.md)、[eBPF 引擎](./05-ebpf-capture-engine.md)、[libpcap 引擎](./06-libpcap-capture-engine.md)。
