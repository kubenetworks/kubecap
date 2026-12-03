---
title: 08 Ingestion 与损失核算
date: 2026-12-03
status: 当前实现（as-built）
scope: Server 每代输入泵、有界队列、协议处理、批量写库、持久化后发布、损失计数与受控最终 flush
---

# 08 Ingestion 与损失核算

## 1. 目的、范围与边界

本卷描述 Agent 包已经进入 Controller 的 `stream.Packets` 之后，Server 如何接收、排队、解析、写入 ClickHouse、发布 live，并核算未被整批确认的输入。核心不变量是：**生产路径中，只有 `WriteBatch` 整体成功才增加 Persisted 并发布；所有已从未关闭 input 取出、但未获持久化确认的包必须进入 queue/write/abandoned 核算之一。**

相邻职责：

- Agent 的 sequence、限速、ring、RPC batch 与终端 Stats 属于 [07 Agent gRPC 与 generation](./07-agent-grpc-and-generation.md)；本卷只消费统一 `capture.Packet`。
- TCP/HTTP/DNS 的内部算法属于 [09 协议解析与重组](./09-protocol-analysis.md)；本卷确定它们在写库前的调用位置。
- 三表写入、重试与 canonical 读取属于 [10 ClickHouse 存储](./10-clickhouse-storage.md)。
- 持久化成功后的订阅、压缩 gap 和浏览器恢复属于 [11 实时传输与缺口恢复](./11-live-delivery.md)。
- 系统共同口径见[总规范](../technical-spec.md)和[分册导航](./README.md)。

非目标：不提供跨表事务、断流 backfill、Agent 重放、exactly-once 物理写入或跨 Server 副本广播。`Persisted/Written` 是逻辑整批确认，不是三表原子提交证明。

## 2. 调用方、输入、输出与依赖

### 2.1 调用链与 owner

```text
SessionReconciler.consumeGeneration
  owner: Controller；拥有 run、Agent stream、代次和停止顺序
  |
  +-- AgentStream.Packets (receive-only channel)
  +-- AgentStream.Stats / AgentStream.Err
  |
  `-- Ingester.RunSessionWithOptions(ctx, metadata, input, options)
        owner: Ingester；拥有本代 queue、pump、consumer、batch、processor
          |-- protocol.DecodePacket + sessionProcessor.parse
          |-- BatchWriter.WriteBatch
          |-- Hub.PublishBatch（仅写成功）
          `-- caller-owned SessionStatsHandle + process-wide atomics
```

| 输入 | 实际内容/约束 |
| --- | --- |
| `ctx` | 本代 parent context；取消原因决定失败损失归为 `abandoned` 还是 `write`。 |
| `traffic.SessionMetadata` | SessionID、namespace、workload kind/name、Pod name/UID、node；由 Decode 复制到 packet record。 |
| `input <-chan capture.Packet` | 每包含完整 `(sessionID,generation,sequence)`、capture timestamp、link type、direction、original length 和捕获字节。 |
| `Options` | `StoreRaw`、调用方持有的 `Stats`、`CancelCapture`、`OnQueueDrop`、`FinalFlushTimeout`。 |

| 输出/副作用 | 确认点 |
| --- | --- |
| `WriteBatch(ctx, packets, raw, messages)` | 一次逻辑调用包含一个 packet batch 及同批可选 raw、已完成应用消息。 |
| `Hub.PublishBatch(packets)` | 只有整个 WriteBatch 返回 nil 后执行；不传 raw 或 application payload。 |
| `RunSessionWithOptions` error | input 正常关闭且末批成功时 nil；普通 writer error 包装为 `write ingestion batch: ...`；取消可返回 context error。 |
| 进程指标 | Received、Written、drop reason 和实际 queue depth。 |
| 每代句柄 | 调用方可在运行中读取原子计数，并在代结束时并入 Session 累计。 |

### 2.2 公开入口与兼容差异

| 入口 | StoreRaw | 每代 Stats | coordinated final flush |
| --- | --- | --- | --- |
| `RunSession` | 固定 true | 无 | 无 |
| `RunSessionWithStats` | 固定 true | 有 | 无 |
| `RunSessionWithOptions` | 只有显式 `StoreRaw=true` 才写 raw | 可选 | 只有 `CancelCapture != nil && FinalFlushTimeout > 0` 才启用 |

生产 Controller 使用第三个入口，传入 `StoreRaw` 策略值、新代 `SessionStatsHandle`、`CancelCapture=cancel`、10 秒 `FinalFlushTimeout` 和 queue-drop 回调。切换 `storeRaw` 会推进 capture generation，但不追溯修改旧代 raw。

`BatchWriter` 是唯一存储依赖；`Hub` 可为 nil，此时写成功仍增加 Persisted 和 Published，但没有实际订阅发布动作。Published 的准确含义是“写成功后已经越过发布调用点”，不是浏览器已收到。

## 3. 配置、常量与资源所有权

| 项 | 默认/生产配置 | 当前规则 |
| --- | --- | --- |
| 每代 queue | `INGEST_QUEUE_SIZE=10000` packets | 生产 env 必须是正整数；Ingester 对非正 Config 回退 10000。 |
| packet batch | `CLICKHOUSE_BATCH_SIZE=5000` packets | 生产 env 必须是正整数；Ingester 对非正值回退 5000。 |
| 部分批 flush | `CLICKHOUSE_BATCH_INTERVAL=500ms` | 入口只要求 `time.ParseDuration` 成功；零/负值由 Ingester 回退 500ms。 |
| 最终 flush | 固定 10s | 生产不可由 env 调整；需要 CancelCapture 同时存在。 |
| 重组预算 | Server 共享 512 MiB logical ledger | NewIngester 未注入时使用同一 Ingester 的共享预算；详见 [09](./09-protocol-analysis.md)。 |

每个 `runSession` 新建一个容量为 QueueSize 的 `queue`、一个 `pumpDone`、一个 input-pump goroutine、一个 consumer 调用栈、一个 timer，以及 Session-local `sessionProcessor`。本代结束 `defer reassembler.Close()`；queue metric 在开始和结束都置零。`SessionStatsHandle` 由 Controller 持有，Ingester 不维护需要清扫的全局 Session registry。

## 4. 正常状态机与并发规则

### 4.1 input pump

pump 是唯一正常读取 input 的 goroutine。每取出一个包，执行顺序固定为：

```text
从 input 实际 receive 成功
  -> process.received++；metrics.IngestReceived(1)
  -> stats.received++（若提供）
  -> 非阻塞 select { queue <- packet : default }
       成功：包归 queue 所有
       失败：丢当前新包，QueueDropped++，随后调用 OnQueueDrop
  -> 正常 enqueue/dequeue 路径更新 queue-depth gauge
```

因此 Received 的观测点是“从 input 取出”，不是网卡收到，也不是写库成功。queue 满时不会为了保留当前包而无限阻塞；旧 queue 项不被驱逐。`len(queue)` 只是采样时的 channel 长度，不是全局精确瞬时值。

### 4.2 consumer 正常循环

consumer 是唯一从 queue 读取并调用 writer 的执行体，单个 incarnation 内没有并行 WriteBatch。select 监听：

1. 内部/parent context 完成；
2. queue 新包；
3. queue 被 pump 关闭；
4. batch timer 到期。

input 正常关闭时，pump 先 `close(queue)`；consumer 会继续读出 queue 中所有已接受包，最后 flush 部分批。只有成功走到 queue 关闭且末批成功，正常路径才返回 nil。

### 4.3 锁与原子

- process-wide 和每代 packet counters 都使用 `atomic.Uint64`；多个 Session 可并发运行。
- 每个 Session 的 queue、pump、consumer、connection tracker 和 Reassembler 独立；同一 consumer 串行调用解析器。
- 多次 atomic load 组成的 Snapshot 不是事务快照；只有在稳定、无未决写时才使用严格守恒等式。
- `CancelCapture` 被 `sync.Once` 包装，consumer、pump 和 runSession 的重复停止不会重复执行底层 cancel。
- 最后等待 `<-pumpDone` 没有独立额外 deadline，详见最终 flush 限制。

## 5. 解析顺序、storeRaw 与批内容

每个出队 packet 严格按以下顺序处理：

```text
record = protocol.DecodePacket(packet, metadata)
applicationMessages = sessionProcessor.parse(record)  // 仍可读 transient payload/TCP fields
record.ApplicationPayload = nil
append(packets, record)
if storeRaw:
    append(raw, RawPacket{
        Key: record.Key, Timestamp: record.Timestamp, LinkType: record.LinkType,
        OriginalLength: record.OriginalLength, Data: packet.Data,
    })
for message in applicationMessages:
    append(messages, makeProtocolMessage(record, message))
if len(packets) >= BatchSize:
    flush()
```

关键结果：

- 应用解析发生在任何持久化之前；解析中的资源超限或 malformed suffix 可停止该 flow 的应用分析，但不会删除当前基础 packet/raw。
- `ApplicationPayload`、`TCPSequence/SYN/FIN/RST` 只作瞬态输入；ApplicationPayload 不进入 packets 表，也不进入 live DTO。raw 的权威字节来自原始 `packet.Data`。
- `storeRaw=false` 只令 raw slice 为空；基础 metadata、DecodeError、layers/details 和 HTTP/DNS messages 照常写入。
- raw 保留 capture timestamp/link type/original length；CapturedLength 不单独存在 raw 记录中，实际长度由 `Data` 决定。
- `makeProtocolMessage` 从 full details 注入的 `flow_id/message_id/request_message_id` 提取索引字段；数据库保存 full DetailsJSON，授权后的动态脱敏不在本层完成。

## 6. Batching 与定时 flush

### 6.1 flush 条件

| 条件 | 行为 |
| --- | --- |
| `len(packets) >= BatchSize` | 立即同步 WriteBatch；成功后清三个 slice。 |
| timer 到期 | flush 当前部分批，然后 `timer.Reset(BatchInterval)`。 |
| queue 正常关闭 | drain 后 flush 最后的部分批并返回。 |
| `len(packets)==0` | 不调用 writer，即使其他 slice 理论上非空。 |
| WriteBatch error | 当前三个 slice 不清空，返回当前 `len(packets)` 供损失核算。 |

容量达到 BatchSize 的 flush 不主动重置 timer；之后到期可能执行一次空 flush。timer 在 consumer 返回时 Stop，并尽力清掉已排队的 timer event。

### 6.2 持久化后发布的精确伪代码

```text
if len(packets) == 0: return success
err = writer.WriteBatch(ctx, packets, raw, messages)
if err != nil: return error; 不增加 Persisted/Published；不调用 Hub

N = len(packets)
process.persisted += N
metrics.IngestWritten(N)             // 同时增加 packets_written_total
stats.persisted += N
if hub != nil: hub.PublishBatch(packets)
process.published += N
stats.published += N
packets/raw/messages = empty
```

writer 内部按表重试时，以上步骤仍只发生一次。`accepted_records_total` 可能包含重复物理接受，不等于这里的 Persisted；canonical query 负责读取去重。

## 7. 每代损失定义与守恒公式

### 7.1 计数定义

| 字段 | 含义 |
| --- | --- |
| `Received` | 本代 pump 从 input 实际取出的包，包括之后 queue drop、当前批失败和取消 drain 的包。 |
| `Persisted` | WriteBatch 整体成功后确认的 packet 数。 |
| `Published` | WriteBatch 成功并越过 Hub.PublishBatch 调用点的 packet 数。 |
| `QueueDropped` | 已 Received、但非阻塞 enqueue 失败的新包数。 |
| `WriteDropped` | parent 未取消时，未获整批确认的 pending/queue/input 损失。 |
| `Abandoned` | parent 已取消时，同类最终未确认损失。 |
| `Dropped` | `QueueDropped + Abandoned + WriteDropped`。 |

稳定且没有正在执行的 write 时，本代满足：

```text
I.Dropped  = I.QueueDropped + I.WriteDropped + I.Abandoned
I.Received = I.Persisted + I.Dropped
成功路径   I.Published = I.Persisted
```

writer 执行期间或原子 Snapshot 跨越更新时，不应把瞬时三数强等式当作锁保证。

### 7.2 queue overflow 公式

对每次非阻塞 enqueue 失败：

```text
Received    = 旧值 + 1       // 已先计数
QueueDropped = 旧值 + 1
Persisted   = 不变
Published   = 不变
OnQueueDrop()                // 在 drop 计数改变之后同步执行
```

现有单测用容量 1、阻塞首包 writer 和 4 个 input 验证：Received=4、QueueDropped=2、最终 Persisted=Published=2，且回调发生两次。

### 7.3 writer error/取消时的 pending、queue 与 input

令 consumer 返回错误时：

```text
P = len(当前未成功 packets)     // raw/messages 随该 packet batch 一并失去整批确认
Q = len(queue)                 // 在 pump 终止、最终 drain 完成后读取
```

runSession 随后按 parent 状态归类：

```text
parent.Err() == nil: WriteDropped += P + Q，reason="write"
parent.Err() != nil: Abandoned  += P + Q，reason="abandoned"
```

input 尾部如何进入公式取决于 Options，不能混写：

| 路径 | pump 的终止行为 | 尾部损失归属 |
| --- | --- | --- |
| 生产 writer error，CancelCapture+正 FinalFlushTimeout | consumer 返回后 cancel producer/internal ctx；pump range input 到关闭，仍尝试 enqueue | 成功 enqueue 的尾包进入最终 Q；queue 满者进 QueueDropped；P+Q 归 WriteDropped。 |
| parent 取消且未启用正 FinalFlushTimeout，但 CancelCapture 存在 | pump 调 CancelCapture，再 range input 到关闭，每个尾包先 Received++ | 每个尾包直接归 Abandoned；P+Q 也归 Abandoned。 |
| 兼容入口无 CancelCapture | 内部取消使 pump 直接返回 | 尚未从 input 取出的包不属于 Received，Ingester 不声称知道其数量。 |
| 正常 input close | pump close(queue)，无错误损失分支 | 已接受 queue 全部 drain，末批成功才返回 nil。 |

现有失败测试以 6 个已接收包构造“当前批 2 + 已接受 queue 4”：writer error 得 `Received=6, WriteDropped=6`；parent 取消得 `Received=6, Abandoned=6`，两者 Persisted=0 且守恒。

writer error 后错误向上传，Controller 取消当前流、结束旧代，并以 `IngestionFailed` 进入无 backfill 的新 generation 重连。失败批绝不发布。

## 8. queue Degraded 回调与 Controller 状态

生产 `OnQueueDrop` 在 pump goroutine 中同步执行：

```text
setSessionStatus(
  phase=Degraded,
  reason=IngestionQueueFull,
  message="Ingestion queue overflow dropped captured packets",
  run=当前 run,
  info=当前 stream.Info,
)
```

- 回调在 QueueDropped 和每代/进程指标更新后执行，因此状态读取能看到已经发生的损失。
- 每个被丢新包都调用一次，没有去抖或速率限制；K8s status 写错误被忽略。
- 回调使用 `context.Background()` 并执行 conflict-retry status update，可能阻塞 pump；“queue send 非阻塞”不等于整个回调无阻塞。
- 后续可信 Info/正常运行可再次显示 Running，但数值 drop 不回退，既有 `transportLossUnknown` 也不清除。
- queue overflow 本身不直接终止 ingestion；后续 writer 正常时，保留包仍继续写库和发布。

## 9. Session 跨代计数公式

Controller 的 `captureRun` 保存前代 finalized totals、当前代 caller-owned Stats、最近 Agent Stats 和粘滞 unknown bit。当前代定义：

```text
I = current SessionStatsHandle.Snapshot()
A = 最近 Agent Stats（仅 hasAgentStats=true 时有效）
agentDropped = A.RateDropped + A.RingBufferDropped + A.QueueDropped；无 Stats 时为 0
currentReceived = I.Received + agentDropped
if hasAgentStats && A.Received > currentReceived:
    currentReceived = A.Received
currentWritten = I.Persisted
currentDropped = I.Dropped + agentDropped
```

跨代 Session status 为：

```text
status.received = finalized.received + currentReceived
status.written  = finalized.written  + currentWritten
status.dropped  = finalized.dropped  + currentDropped
status.transportLossUnknown = finalized.unknown OR 当前 run.unknownLoss
```

规则与例外：

- `PacketRateDropped`、`ByteRateDropped` 是 RateDropped 的细分，不再相加；Agent Sent 不进入公式。
- 新代开始清当前 Agent Stats；代结束先把当前 snapshot 合入 totals，再释放 current 指针。
- `A.Received` 的 max 规则允许 Controller 层 `Received > Written + Dropped`，用于暴露无法细分的传输/时序差额；严格等式只属于稳定的 Ingester 本代口径。
- 状态主要在 Agent Stats、phase 变化和显式 reconcile 时写 K8s，不是每写一批就更新。
- `transportLossUnknown` 是独立粘滞 bit；重连、换代和恢复 Running 均不清零，不能用三个数值替代它。

## 10. coordinated final flush 与进程关停

### 10.1 状态机

只有同时提供 CancelCapture 和正 FinalFlushTimeout 才进入协调路径：

```text
正常运行
  | parent ctx Done
  v
consumer startDrain: CancelCapture() 一次
  + pump 收到内部 ctx Done，也调用同一个 once CancelCapture
  + consumer ctx = WithoutCancel(旧 ctx) + FinalFlushTimeout
  v
pump range input 至关闭；consumer 继续 decode/enqueue-drain/WriteBatch/PublishBatch
  |                         | writer/timeout error
  | queue 关闭、末批成功     v
  |                         abandoned 核算并返回错误
  v
runSession 再调 once CancelCapture、cancel 内部 ctx、等待 pumpDone
  v
返回 nil（即使 parent 原因为 Canceled）
```

最终写 context 不受 parent 取消影响，但有明确 10 秒生产预算。flush 期间到达的包仍增加 Received，queue 满仍 QueueDropped。超时或 writer 失败时，因 parent 已取消，pending+queue 归 Abandoned；pump 后续可观测 input 也按所选终止路径核算。

### 10.2 Server 关闭顺序与限制

Server 主进程先 cancel 驱动，再在共享 10 秒清理预算内并行关闭 application/admin HTTP，等待 application/admin/controller workers 全退出；Controller stopAll 先请求 Agent remote Stop，再 cancel 本地 run 并等最终 ingestion。只有 workers 全部退出后才 `Store.Close()`，避免末批与连接关闭竞争。

**限制：**FinalFlushTimeout 限制 consumer 使用的写 context，但最后 `<-pumpDone` 没有第二个独立 timeout。如果自定义 CancelCapture 不能使 input 关闭，等待可超过 FinalFlushTimeout。生产有界关闭依赖 Agent stream/channel 正常关闭；不能把 10 秒写成覆盖任意恶意/卡死 input 的绝对证明。

## 11. 非原子多表与具体失败例子

ClickHouse 写顺序固定为 `packets -> packet_payloads -> protocol_messages`，无跨表事务。Ingester 只看到最终 `WriteBatch` 返回值。

| 例子 | 数据库可能状态 | Ingester/live/计数 |
| --- | --- | --- |
| packets 写成功，raw 永久失败 | packets 行可能已接受；raw 不完整；messages 未执行 | 整批返回 error，不 publish；packet 数计 WriteDropped 或 Abandoned，Persisted 不增加。 |
| packets/raw 成功，messages 失败 | 基础包和 raw 可能都存在，消息表缺本批 | 同样按整批未确认计 loss；不能声称“失败即数据库无行”。 |
| 某表暂时错误后重试成功 | 同业务 key 可产生重复物理 parts | 整批成功才 Persisted/Publish；读取 canonicalization 去重。 |
| raw TTL 已到期、metadata 未到期 | packet 可查，raw 不存在 | 不是新 write loss；detail 仍可有 metadata，export 报 missing。 |
| ClickHouse 恢复后新一代写入 | 旧部分行与新行共存 | 新批 Written 增长且 API 可见；断流/失败窗口没有自动 backfill。 |

因此 drop 的准确解释是“该逻辑输入未获得整批成功确认”，不是“三表绝无残留”。反过来，查询只返回 canonical row 也不等于物理只写一次。

## 12. 错误、可观测性与敏感数据边界

| 信号 | 生产语义 |
| --- | --- |
| `kubecap_ingest_received_total` | 从 input 实际取出的包。 |
| `kubecap_packets_written_total` | WriteBatch 整体成功的 packet 数；与 IngestWritten 共用 collector。 |
| `kubecap_ingest_dropped_total{reason}` | queue/write/abandoned；其他值归一化为 other。 |
| `kubecap_ingest_queue_depth{session}` | 每 Session channel len 采样；非法 UUID 使用 `unknown`。 |
| ClickHouse calls/attempts/accepted | 见 [10](./10-clickhouse-storage.md)，不能代替 Ingester 损失。 |
| Session phase/counters | 定期跨代投影；queue drop 另有即时 Degraded 回调。 |

Ingester 不把 raw bytes、payload、headers、token 或用户身份写入指标 label。full HTTP details/raw 可进入敏感存储边界；live 由 Server DTO 始终脱敏。writer 错误会带底层上下文给 Controller 日志/condition 流程，但普通 HTTP 查询不会向用户泄露 SQL 文本。

## 13. 端到端顺序示例

假设 Session `s`、generation 8、BatchSize=2、storeRaw=true，input 依次含 sequence 10/11/12，且 sequence 10/11 重组出一个 HTTP response：

1. pump 对 10/11/12 各执行 Received++并非阻塞入队；若无溢出，QueueDropped=0。
2. consumer 解码 10，parse 未完成 response；清 record.ApplicationPayload，append packet/raw。
3. consumer 解码 11，parse 完成 response；以 11 的 packet key 作为消息触发 Key，packetSequences 可包含 10/11；append packet/raw/message。
4. 达到两个 packets，Store 先写 packets，再写 raw，再写 messages；暂时错误按存储规则重试。
5. 全部成功：Persisted+=2，发布 sequence 10/11，Published+=2；浏览器看不到尚未确认的批。
6. input 还有 12，未达 BatchSize；timer 到期写第三批。若第三批 packets 已接受而 raw 最终失败，12 计 WriteDropped，不发布，尽管 packets 表可能已有 12。
7. parent 受控取消时先停止 Agent producer；若尾包已在 input，最终 drain 在 10 秒写 context 下处理。全部成功可 nil 返回，超时部分计 Abandoned。
8. 代结束把本代 I 与最近 Agent Stats 合入 Session 累计；旧代已持久化行仍按完整 key 查询，不重放旧流。

## 14. 测试与证据边界

### 14.1 Unit/race

[`internal/ingest/ingester_test.go`](../../internal/ingest/ingester_test.go) 覆盖：独立/每代计数、真实 queue depth、共享重组预算、写前无发布、storeRaw=false、失败不发布、完整/部分/定时 batch、queue overflow 和回调次数、open-input 取消、final flush、buffered Agent input、当前批+queue 的 write/abandoned 守恒、双向 HTTP、late SYN、UDP DNS 和并发 Sessions。

[`internal/controller/lifecycle_review_test.go`](../../internal/controller/lifecycle_review_test.go) 与 [`session_controller_test.go`](../../internal/controller/session_controller_test.go) 覆盖 storeRaw 传递、queue loss Degraded、换代计数保留、ingestion failure 重连、remote drain 先于本地取消及 unknown loss。CI 的 unit job同时执行普通、race 和 vet。

### 14.2 Integration、Kind、CI 与性能

- ClickHouse 真容器九场景由 integration job 执行，存储细节见 [10](./10-clickhouse-storage.md)。
- Kind functional/security 覆盖 ClickHouse outage 新 drop、恢复后 Written 增长和 API 可见；GitHub Actions run `46926038596` 在 `3d9b72e` 的四个 job 全部 SUCCESS。
- 独立 overload 最终证据记录 31,069 drops = Agent queue 1,702 + ingest queue 260 + ingest write 29,107，恢复和对账通过。它证明该次有界降级，不证明任意负载无损。
- 30 分钟 acceptance 与 90 秒 overload 不在每次 GitHub CI 中运行；真实性能来自独立 Kind 运行。
- kernel matrix、Wireshark、真实 uninstall 和真实 CA rotation 均 NOT VERIFIED；它们不是本卷代码路径的替代测试。

## 15. 已知限制与后续修正

| 项 | 当前行为/影响 | 后续要求 |
| --- | --- | --- |
| 三表非原子 | 部分行可存在，同时整批计 loss；查询去重不是事务。 | 若需要强事务，必须另行设计；当前不得改写成原子保证。 |
| final pump wait | 写 context 有期限，最后 pumpDone 无独立期限。 | 若要覆盖卡死 producer，需增加可证明的 channel 关闭/等待期限及回归。 |
| Session 状态非实时 | 计数主要随 Stats/phase/reconcile 更新；Snapshot 也不是多字段事务。 | 对账必须说明观测时点，避免把短暂差额当新丢失。 |
| queue 回调可阻塞 | 每次 drop 同步执行 K8s status 更新，错误忽略。 | 如需限流/合并回调，必须保留先计数、可见 Degraded 和关闭安全。 |
| Published 措辞 | 表示越过发布调用点，不是 WebSocket/浏览器确认。 | 运维和测试不得将其当端到端送达回执。 |
| 无 backfill | writer/stream 失败后以新代恢复，不补抓旧窗口。 | 浏览器只能恢复已持久化历史；Agent 缺口另由 generation/unknown 表示。 |

## 16. 一手源码索引

- [`internal/ingest/ingester.go`](../../internal/ingest/ingester.go)：Options、queue/pump/consumer、batch、损失、flow 接入和消息转换。
- [`internal/controller/session_controller.go`](../../internal/controller/session_controller.go)：生产 Options、Degraded 回调、run 停止与跨代计数。
- [`cmd/kubecap-server/main.go`](../../cmd/kubecap-server/main.go)：env、共享 Ingester/Hub、migration 和 worker 启动。
- [`cmd/kubecap-server/shutdown.go`](../../cmd/kubecap-server/shutdown.go)：workers 先于 Store.Close 的总预算关闭。
- [`internal/traffic/types.go`](../../internal/traffic/types.go)：PacketRecord、RawPacket、ProtocolMessage 和瞬态字段边界。
