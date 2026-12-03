---
title: 11 实时传输与缺口恢复
date: 2026-12-03
status: 当前实现（as-built）
scope: 持久化后 Hub 路由、有界订阅、64 包 WebSocket batch、安全握手与 deadline、generation-aware gap、前端重连/暂停/去重/恢复及证据门槛
---

# 11 实时传输与缺口恢复

## 1. 目的、范围与边界

本卷描述 ClickHouse 整批写成功后，PacketRecord 如何经 Hub 和 WebSocket 到达 React 分析器，以及慢客户端、断连和恢复如何处理。live 不是独立采集通道：**Ingester 只有在 WriteBatch 整体成功后才调用 Hub；失败批不发布。**

- 写库确认、计数和 final flush 见 [08 Ingestion 与损失核算](./08-ingestion-and-loss-accounting.md)。
- packet identity、details 与应用消息来源见 [09 协议解析与重组](./09-protocol-analysis.md)。
- 历史 HTTP 查询、cursor 与 canonical 行见 [10 ClickHouse 存储](./10-clickhouse-storage.md)。
- 共同身份、安全和证据规则见[总规范](../technical-spec.md)及[分册导航](./README.md)。

非目标：Hub replay、Agent 断流 backfill、跨 Server 副本 live 广播、浏览器确认回执、raw/PCAP 的 WebSocket 传输，或“gap envelope 内每个序号都曾被抓到”的证明。Hub gap 专指 subscriber queue compaction；Agent reconnect 由 Session Degraded、新 generation、unknown bit和浏览器 full-Session reconciliation 表示。

## 2. 组件、公开数据与调用关系

```text
Ingester flush（WriteBatch 已成功）
  -> Hub.PublishBatch([]PacketRecord)
       -> 按 SessionID 分组 -> 每 64 packets 切 chunk -> subscriber.events
  -> serverapi.live WebSocket loop
       -> 已排队单包非阻塞合并，至多 64
       -> packet/batch/gap JSON（packet 永远脱敏）
  -> web/src/api.ts connectLive
       -> batch 按数组顺序展开 -> App canonical Map / gap recovery
  -> gap 或重连
       -> GET /api/v1/packets 多页 cursor -> 本地 range/filter -> 原子合并恢复结果
```

| 数据/接口 | 字段与语义 |
| --- | --- |
| `traffic.LiveEvent` | 三者之一：`Packet *PacketRecord`、`Batch []PacketRecord`、`Gap *Gap`。 |
| `traffic.LiveBatchSize` | 固定 64 packets；不是 Agent gRPC 的 256 packet/10ms batch。 |
| `Gap` | SessionID、单代兼容字段 Generation/FirstSequence/ThroughSequence、Ranges、LastSequence。 |
| `GapRange` | Generation、FromSequence、ThroughSequence；内存中均为 uint64，范围双端包含。 |
| `Hub.Subscribe(sessionID,size)` | 返回 receive-only event channel 和幂等 unsubscribe。 |
| `Hub.Publish/PublishBatch` | 非阻塞向匹配 Session 的 subscribers 发布。 |
| `GET /api/v1/live` | 必需 namespace/session；认证、Origin、viewtraffic、Session membership 后升级。 |
| `connectLive` | 浏览器同源 ws/wss；返回 close 函数，输出 packet/gap 和 live status。 |

Live packet DTO 字段为 `id,sessionID,generation,sequence,namespace,workloadKind?,workloadName?,podName?,timestamp,source,destination,protocol,length,capturedLength,originalLength,direction?,layers?,summary,parseError?,details`。live 不附 rawBase64，不输出 transient ApplicationPayload；details 以无 viewpayload 的脱敏路径生成，即使用户另有 viewpayload 也一样。

## 3. Hub 注册、路由、上限与 queue depth

### 3.1 注册生命周期

生产 `NewHub(10000)` 限制全进程 subscribers。`Subscribe` 规则：

1. size<=0 归一为 1；NewHub 的 maxClients<0 归一为 0。
2. 在 Hub mutex 下检查 `len(clients) >= maxClients`。
3. 达上限时返回一个已关闭 channel 和 no-op cancel；WebSocket 已经升级，随后读到 closed channel 并关闭连接，不是握手前 429。
4. 成功时把 subscriber 指针加入全局 set，并按 SessionID 路由。
5. unsubscribe 用 `sync.Once`，在 mutex 下删除并 close channel；重复调用安全，释放 maxClients 槽。

Router 构造时若 Hub 支持 `SetQueueDepthCallback`，注册生产指标回调。回调在 enqueue/compaction/unsubscribe 等转移后执行；设置回调时也会为现有 Session 初始化当前深度。

### 3.2 QueueDepth 的单位和锁

```text
Hub.QueueDepth(sessionID) = Σ len(client.events)，仅该 Session 的全部 subscribers
```

单位是** queued LiveEvent 数**，不是 packets 或 bytes。一个预批 Batch 无论含 1 还是 64 包都占一个 event；所以 256-event queue 的实际 packet 表示数随 batch 形态变化。details 字符串和记录大小也使它不是固定字节预算。

Hub mutex 串行 Subscribe、unsubscribe、PublishBatch 和 QueueDepth；发布不会等待慢 client。每个 Session 发布完成后暂时解锁执行 depth callback，再重新加锁处理下一 Session。`bySession` 是 Go map，跨 Session 发布顺序不作保证；同 Session records 保持输入顺序。

## 4. 64-packet batches 与 WebSocket 二次合并

### 4.1 Hub PublishBatch

```text
bySession = 按 packet.Key.SessionID 分组，保持各 Session 内输入顺序
for each session:
    for records[start:start+64]:
        chunk = 拷贝该 slice 的 PacketRecord 元素
        len(chunk)==1 -> LiveEvent.Packet=&chunk[0]
        len(chunk)>1  -> LiveEvent.Batch=chunk
        对每个同 Session subscriber 非阻塞 enqueue；满则进入 gap compaction
```

chunk slice 是新拷贝，生产者发布后不得再修改记录或共享的可变内容。单包与多包线上形态分别为：

```json
{"type":"packet","packet":{"id":"M2Q2ZjJiNzAtMmM2NC00YzgyLTlmMmUtZTZlMjM2YTlkYjUxOjI6NDM","sessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","generation":2,"sequence":43,"namespace":"shop","timestamp":"2026-12-02T00:00:01Z","source":"10.0.0.1:12345","destination":"10.0.0.2:80","protocol":"TCP","length":100,"capturedLength":100,"originalLength":100,"summary":"TCP 10.0.0.1:12345 -> 10.0.0.2:80","details":{}}}
```

```json
{"type":"batch","packets":[{"id":"M2Q2ZjJiNzAtMmM2NC00YzgyLTlmMmUtZTZlMjM2YTlkYjUxOjI6NDM","sessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","generation":2,"sequence":43,"namespace":"shop","timestamp":"2026-12-02T00:00:01Z","source":"10.0.0.1:12345","destination":"10.0.0.2:80","protocol":"TCP","length":100,"capturedLength":100,"originalLength":100,"summary":"TCP 10.0.0.1:12345 -> 10.0.0.2:80","details":{}},{"id":"M2Q2ZjJiNzAtMmM2NC00YzgyLTlmMmUtZTZlMjM2YTlkYjUxOjI6NDQ","sessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","generation":2,"sequence":44,"namespace":"shop","timestamp":"2026-12-02T00:00:02Z","source":"10.0.0.1:12345","destination":"10.0.0.2:80","protocol":"TCP","length":100,"capturedLength":100,"originalLength":100,"summary":"TCP 10.0.0.1:12345 -> 10.0.0.2:80","details":{}}]}
```

`packets` 是 packetDTO object 数组，最多 64 项，不含 raw。

### 4.2 WebSocket `collectLivePacketBatch`

当首个 event 是单包时，Server 把它加入输出，并只 drain **当前已经排队**的后续单包，至多到 64：

- 不为凑批等待新流量；
- 遇预批 Batch 或 Gap，先写已经收集的单包，再写该 pending event；
- 首 event 本身是 Batch/Gap 时直接作为 pending 写；
- channel 在 drain 中关闭时，先写已收集 packets，再结束；
- 空/无效 LiveEvent 不产生输出。

因此 gap 不会因合并单包而被隐藏或越过。WebSocket batch 与 Hub 预批共享 64 上限，但二者发生位置不同。

## 5. 队列溢出、inclusive ranges 与压缩算法

### 5.1 压缩触发

某 subscriber enqueue 当前 chunk 失败时，Hub 在同一 mutex 下：

1. drain 该 subscriber 当前全部 events，包括旧 Gap；
2. 把 drained packets 和当前未能入队的整个 chunk 都纳入损失 envelope；
3. 合并成一个 Gap并非阻塞写回刚清空的 queue；
4. 后续新 chunk 继续正常入队，所以 Gap 后仍可收到新包。

发布者不等待，也不用更大 queue 掩盖慢客户端。被 drain 的 packet 已持久化，所以浏览器可通过 HTTP 历史查询恢复，而不是 Agent 重抓。

### 5.2 每代 inclusive envelope

```text
byGeneration = map[generation]GapRange
include(packetKey):
    若该 generation 不存在：from=through=sequence
    否则：from=min(from,sequence)，through=max(through,sequence)

旧 Gap：
    有 ranges：把每个 range 的 from/through 两端并入对应 generation
    无 ranges：把旧 generation 的 first 与 through 并入；through=0 时用 lastSequence
当前 chunk：逐包 include
ranges：按 generation 升序输出
lastSequence：所有 through 的最大值
```

若只有一个 generation，顶层 `generation/fromSequence/throughSequence` 同时填该 range；多代时这三个字段保持零值，调用方必须读 ranges。`lastSequence` 只是跨代最大 through 的兼容 alias，不能还原多代范围。

范围双端包含，但只是 drained+current packet 的 min/max envelope：

```text
range=[41,42] 表示 41 和 42 都需纳入恢复；
不表示 41..42 的每个整数必然存在，也不排除 Agent rate/queue 早已留下序号洞。
```

现有 Hub 测试明确覆盖 41/42 边界、跨代 ranges、旧 Gap 再压缩、194 包溢出后保留最后 2 包，以及 Gap 后 sequence 4 继续送达。

### 5.3 当前实际 JSON 标签缺口

顶层 gap map 由 WebSocket 明确写成小写 camelCase：`type/sessionID/generation/fromSequence/throughSequence/lastSequence/ranges`。但 `ranges` 直接序列化 `[]traffic.GapRange`，该 Go struct 当前**没有 JSON tags**，所以实际 range object 使用 Go 字段名：

```json
{"type":"gap","sessionID":"s","generation":2,"fromSequence":41,"throughSequence":42,"lastSequence":42,"ranges":[{"Generation":2,"FromSequence":41,"ThroughSequence":42}]}
```

前端 `GapRange` 和 `gapRanges()` 当前读取的是 `generation/fromSequence/throughSequence` 小写字段。它对任何非空 `ranges` 直接返回，不再回退顶层字段，因此真实 Hub 产生的 Gap（包括单代 Gap）在浏览器中会出现 undefined range 字段，`packetInGap` 无法按预期匹配。现有 WebSocket 单测只检查单代顶层字段，前端多 range 测试手工使用小写 fixture，没有覆盖真实 Server JSON→浏览器链路。

这是**正确性缺口，需后续修正**：为 GapRange 增加明确小写 JSON tags 或统一 DTO，并添加真实多代/单代 wire-to-recovery 回归。本文保留实际行为，不把测试 fixture 的小写形式写成当前 Server 已保证的输出。

## 6. WebSocket 握手、安全、读写与终止

### 6.1 握手顺序

`/api/v1/live` 先经过 Router 的 opaque session authenticate，然后：

| 顺序 | 检查/失败 |
| ---: | --- |
| 1 | session query 非空，否则 400 `session is required`。 |
| 2 | 显式 Origin 非空且 allowed，否则 403；不要求 CSRF。 |
| 3 | 以登录身份对 namespace 执行 core pods/viewtraffic SAR；空 namespace/拒绝/API 失败按通用 400/403/503。 |
| 4 | List 该 namespace CaptureSession，任一 `status.sessionID==session` 即 member；不限制 phase。 |
| 5 | 无 member 404；List 失败 503；Hub 缺失 503。 |
| 6 | gorilla Upgrader 升级；CheckOrigin 再调用同一 originAllowed。 |
| 7 | Upgrade 后才 Hub.Subscribe；client 上限饱和表现为已关闭 channel/随后关闭。 |

认证、SAR、membership 只在握手执行；连接期间没有周期 TokenReview、session expiry 或 SAR 重新检查。浏览器 WebSocket 自动带同源 Origin，API client 不定义子协议或命令消息。

### 6.2 deadline 和资源常量

| 项 | 当前值/语义 |
| --- | --- |
| read/write buffers | 各 4096 bytes。 |
| read limit | 1024 bytes；客户端内容没有命令语义。 |
| 初始 read/pong deadline | 60s；PongHandler 每次 pong 再延长 60s。 |
| ping period | 50s；每次 ping 设置 10s write deadline。 |
| packet/batch/gap write deadline | 每次写前 now+10s。 |
| 每 client queue | 生产 `LIVE_QUEUE_SIZE=256` events；入口 env 要求正整数，Router/Hub 另有非正回退。 |
| 全局 clients | 固定 10000。 |

reader goroutine 仅反复 NextReader 以检测断开；普通客户端消息不刷新 read deadline，Pong 才显式刷新。主 loop 监听 request context、reader done、events 和 ping ticker。写失败、读失败、request 取消或 channel 关闭都会返回，defer 执行 unsubscribe、停止 ticker并关闭 connection。

### 6.3 指标观测点

- `kubecap_websocket_client_queue{session}`：同 Session 全部 subscriber 的 queued events 聚合；非法 Session label 为 `unknown`。
- Router callback 在 Hub 转移后更新；WebSocket 每次事件写后也用 QueueDepth 或本地 channel len 更新。
- `kubecap_websocket_gaps_total{session}`：在 Gap **成功写给该 WebSocket 后**增加，不是在 Hub compaction 时增加。连接在写出前断开不会形成该次发送计数。
- SetWebSocketQueue 同时初始化对应 gap counter 的零基线，使“已观测 Session 零 gap”与 collector 缺失可区分。

## 7. 前端 reconnect、full reconciliation 与状态失效

### 7.1 connectLive

- URL 固定同源 `/api/v1/live?namespace=...&session=...`，https→wss，否则 ws。
- reconnect delay 为 100ms、200ms、400ms…封顶 2s；成功后 failedAttempts 清零。
- 首次 open 不制造 gap；之后每次成功重连注入：

```text
sessionID=当前 Session
generation=0
fromSequence=0
throughSequence=lastSequence=Number.MAX_SAFE_INTEGER
无 ranges
```

这表示全 Session、跨代 reconciliation，因为 Hub 没有 replay。close 清 timer/socket并设 cancelled，之后不再重连；旧 socket 的 message 通过 current 指针和 active guard 丢弃。

- wire batch 按数组顺序展开为 packet callback，packet/gap 原样上送；非法 JSON 把状态置 error。
- 未选 Session 时 live idle；`All sessions (live off)` 不建 socket。非当前 Session 或不满足 applied filters 的 live packet被丢弃。

### 7.2 auth/query/namespace 失效

App 用 authGeneration、queryGeneration、namespaceGeneration 和 query identity 防止旧 snapshot/recovery 写回。身份、namespace 或 query 变化会清恢复队列、live buffer、暂停状态和 canonical map；live effect cleanup 关闭旧连接。Server 不周期复核 WebSocket 权限，因此前端主动失效和关闭是当前客户端侧边界。

## 8. Gap recovery：范围、游标、失败与有界状态

### 8.1 range 解析与兼容

前端支持：

- `ranges[]` 多代范围；
- 旧单 range 顶层 generation/from/through；
- generation=0 为跨代 wildcard；
- 旧式显式全零 generation/from/through 且 lastSequence>0 时，转换为 `[lastSequence,MaxSafeInteger]`；
- 范围比较为 `sequence>=from && sequence<=through`，双端包含。

上述逻辑只有在 wire 字段名符合前端类型时才成立；当前 Server GapRange 大小写缺口见第 5.3 节。

### 8.2 HTTP 恢复算法

```text
同一时刻只允许 1 个 outstanding recovery
from = 1970-01-01T00:00:00.000Z
to   = 本次恢复开始时 now
cursor = 空
repeat:
    GET packets：当前 namespace + gap.sessionID + 当前 filters + from/to + cursor + limit=1000
    每页后在浏览器执行 packetInGap + liveMatches
    collected = 按完整包键 upsert，最多保留最新 5000
    若 nextCursor == 当前 cursor：报“recovery cursor did not advance”
    cursor = nextCursor
until 无 cursor
全部成功后：upsert recovered，再 upsert 恢复期间 live buffer，处理下一 queued gap
任何失败：不合并私有 collected/live buffer，保留 Retry recovery
```

range 不下推为 SQL 条件；Server 会扫描该 Session/过滤/时间范围的全部游标页，浏览器再筛 range。成功文案中的 `N packets loaded` 是有界窗口中此前不存在的新完整 key 数，不是历史缺口总数证明。

### 8.3 outstanding/queued gaps 和溢出

- 一个 outstanding Gap 正在恢复时，后续 Gap 进入 queuedGaps；按 Session、首 range generation/from/through 排序，并以 Session+完整 ranges JSON 去重。
- queued 上限 16，另有 1 outstanding。若已有 full-Session queued gap，新的 queued gap 被其覆盖。
- 队列溢出时压成一个 generation=0/from=0/through=MaxSafeInteger 的 full-Session reconciliation，不直接丢恢复工作。
- 成功后清 outstanding、合并 recoveryPackets，并取最早 queued gap；失败保留当前 outstanding，Retry 先重试它，不越过到后续 gap。

### 8.4 内存有界不等于时间有界

| 结构 | 上限 |
| --- | ---: |
| canonical display Map | 最新 5000 完整包键。 |
| recovery collected | 5000。 |
| recovery 期间 live buffer | 5000，超出保留末尾。 |
| queued gaps | 16 + 1 outstanding。 |

没有总页数、请求数或 recovery deadline上限。长时间、大历史、慢 ClickHouse 下恢复可持续很多请求；`bounded recovery` 只指上述行/queue 内存界限。

## 9. Pause、排序、去重与显示边界

### 9.1 完整键与合并

历史 snapshot、live、HTTP recovery 都按 `(sessionID,generation,sequence)` 字符串 key upsert 到同一 Map。不能只用 sequence，否则换代会互相覆盖。显示排序为：

```text
timestamp 字符串字典序
-> generation 数值
-> sequence 数值
-> 最后保留 5000
```

旧 snapshot 只 upsert，不清除先到的 live/recovered rows；这避免迟到空响应抹掉新数据。普通历史 snapshot 只取一页 limit=200，不自动耗尽 cursor；自动多页只用于 gap recovery。

### 9.2 Pause 的真实含义

- Pause 时将当前 canonical rows 复制为 pausedView并冻结显示。
- WebSocket、snapshot 和 recovery 继续更新后台 canonical Map；暂停期间的 live 仍计入 buffer。
- UI 以 pausedView 中不存在的完整 key 数显示 `N buffered`。
- Resume 切回最新 canonical rows并恢复自动跟随；查询 identity 变化会解除 Pause。
- Pause 不停止 Agent、ingestion、ClickHouse 或 Hub，也不是 Server 背压信号。

## 10. 端到端示例

### 10.1 正常持久化与慢客户端

1. Session `s`、generation 2 的 packet 41/42 已随同一 WriteBatch 成功；Hub 将两个单包发往 queue 容量 1 的某 subscriber。
2. 41 已排队，42 无法入队；Hub drain 41并加入当前 42，形成 inclusive `[41,42]`，queue 中只留 Gap。
3. packet 43 的后续成功批可继续排队；WebSocket 在 Gap 后发送 43，不等待浏览器补完历史。
4. 浏览器收到 Gap 后从 epoch 到恢复开始时间按 1000/页查询，并把同 key 历史行与 live 43 去重。
5. **按当前源码**，Server ranges 使用大写字段而前端读取小写，所以该真实 Gap 的 41/42 range 匹配存在第 5.3 节缺陷；不能把这个示例写成当前已验证恢复成功。修正标签并补链路测试后，才应宣称 41/42 被实际补回。

### 10.2 WebSocket 重连

首次连接正常收包后网络断开，浏览器按 100ms 起步重连。第二次 open 自动生成无 ranges 的 full-Session gap；该路径不经过 GapRange 大小写问题。恢复查询当前 Session 所有代的历史已持久化行，成功后与恢复期间 live buffer 合并。Agent 在断连期间产生但未持久化/未捕获的流量仍无法由 HTTP 补回，Session 的 unknown/generation 需单独观察。

## 11. 测试与证据/门槛关系

### 11.1 Unit、API 与浏览器测试

| 测试层 | 代表场景 |
| --- | --- |
| [`internal/ingest/hub_test.go`](../../internal/ingest/hub_test.go) | Session 隔离、unsubscribe、client 上限、queue depth 聚合、64 chunk、41/42 inclusive、跨代/旧 Gap 压缩、后续包和并发。 |
| [`internal/serverapi/packet_handlers_test.go`](../../internal/serverapi/packet_handlers_test.go) | Origin/namespace/membership、真实 queue metric、脱敏 packet/JSON Gap、batch 不隐藏 gap/秘密、collect 上限。 |
| [`web/src/api.test.ts`](../../web/src/api.test.ts) | 100ms reconnect、重连 full-Session gap、close 后不再连、batch 顺序展开且 gap 保留。 |
| [`web/src/App.test.tsx`](../../web/src/App.test.tsx) | inclusive/generation ranges、legacy zero、queued gap、cursor 耗尽、live buffer、5000 行、后页失败不泄露、最早失败重试、Pause、过滤和身份失效。 |
| Playwright | 真实 production Router + 嵌入 UI，但 K8s/Store/Hub 是 fake；覆盖 live/detail/pause/**无 Ranges 的 legacy 顶层 gap** HTTP recovery/export。不是 Kind 浏览器证明，也不覆盖真实单代/多代 compacted GapRange JSON→浏览器恢复。 |

当前 CI run `46926038596` 在 `3d9b72e` 四 job SUCCESS，包含 unit/race/vet、Web Vitest/build/Playwright和 Kind functional/security。可选 `web/src/api.test.mjs` 仍是 RED fixture（对 PCAPExport object 而非 `.blob` 调 arrayBuffer），不能宣称所有 Web 脚本通过。现有测试没有覆盖第 5.3 节真实 range JSON 标签到前端的组合链路。

### 11.2 30 分钟 acceptance gate

性能只有 `KUBECAP_E2E_PERFORMANCE=1` 时运行；GitHub CI 不执行 30 分钟 acceptance 或 90 秒 overload。acceptance 资格要求 10 Sessions、warmup≥2min、测量恰为 30min、aggregate target=5000 captured pps、约 1KiB UDP。所有 WebSocket 在共享 start 前连接，recorder 与 capture 位于 Kind Linux VM 共时钟，quiesce/settled 使 live 样本与 persisted delta 同区间。

live 相关 gate 包括：

- 实际 collection 覆盖全窗，每 Session 都有 live window；
- live p95≤2s，future-dated=0，read errors=0；
- recorder gaps=0、每 Session WebSocket gap delta=0；
- live samples==persisted delta，10 Session 全覆盖；
- Session identity/Running/generation 稳定，API/UI/独立 Agent/ingest/ClickHouse 计数一致。

最终独立 arm64 Linux 6.8 Kind 运行中，livePackets=**8,911,340**，ClickHouseAcceptedDelta=**8,911,340**，live p95=**511.616751ms**，min=15.351292ms、max=722.7945ms，live gap/WebSocket gap/read errors/future-dated 全 0；30m0.000961817s，offered/captured/persisted 均 4950.7417990513195pps。它证明该次正常负载 live/persistence 对账，不证明所有网络/浏览器条件下无 gap。

### 11.3 Overload 与 NOT VERIFIED

最终 overload 有资格且 PASS，但没有 live recorder；JSON 的 livePackets=0、liveP95Latency 空、live gaps/read errors 零值不是 live-overload 证明。live 结论只能引用 acceptance 或专门 clock-domain probe。

Linux 5.8/5.15/6.1/6.6 × amd64/arm64 八行、Wireshark、真实 uninstall 和真实 CA rotation 均 NOT VERIFIED。它们不能由 WebSocket/前端测试或单个 Kind 环境推断。

## 12. 已知限制与后续修正

| 项 | 当前影响 | 分类/后续要求 |
| --- | --- | --- |
| GapRange JSON 大小写 | Server 输出大写 Go 字段，前端非空 ranges 读取小写；真实 Gap recovery 可不匹配，现有组合测试缺失。 | **正确性缺口**。统一小写 wire DTO并增加单代/多代真实链路回归。 |
| Gap 语义 | inclusive envelope 不是每个序号的存在性/全网丢失证明。 | 保持 HTTP 去重和 Session unknown；不要改成无损声明。 |
| Hub 无 replay | 重连只能 full-Session HTTP reconciliation；Agent 断流也未捕获部分不可恢复。 | 如需 replay，必须另设有界持久事件缓存和授权协议。 |
| 恢复请求无界 | 行/queue 有界，但从 epoch 到 now 全 cursor 扫描，无页数/deadline。 | 后续可设分页/时间预算，但必须把未完整恢复保持为可见状态。 |
| queue 单位 | events 而非 packets/bytes，预批可改变内存占用。 | 容量评审同时考虑 64 packet chunk 和 details 大小，不只看 256。 |
| 握手后授权 | 不周期重新认证/SAR，撤权/到期不会主动终止已连接 socket。 | 需要更强撤权时增加服务端复核，并测试现有连接。 |
| lastSequence/兼容字段 | 多代顶层 generation/from/through 为零，lastSequence 不能还原 ranges。 | 新客户端必须读 ranges；修正 wire 后仍保留兼容测试。 |
| live 无 payload | 即使用户有 viewpayload，WebSocket 也只有脱敏 metadata。 | 完整 raw 必须走授权 packet detail/PCAP，不在 live 增加秘密通道。 |

## 13. 一手源码索引

- [`internal/ingest/hub.go`](../../internal/ingest/hub.go)：注册、路由、队列、64 chunk、gap compaction 和 depth callback。
- [`internal/traffic/types.go`](../../internal/traffic/types.go)：LiveEvent、Gap、GapRange 和 LiveBatchSize；注意 GapRange 无 JSON tags。
- [`internal/serverapi/websocket.go`](../../internal/serverapi/websocket.go)：握手、membership、deadline、二次 batch、脱敏和 gap 指标。
- [`internal/serverapi/router.go`](../../internal/serverapi/router.go)：authenticate 包装、LiveQueueSize 默认和 Hub callback 接线。
- [`web/src/api.ts`](../../web/src/api.ts)：ws/wss、重连、full-Session gap 和 batch 展开。
- [`web/src/App.tsx`](../../web/src/App.tsx)：canonical Map、range/filter、恢复、Pause、队列和 5000 行上限。
- [`web/src/types.ts`](../../web/src/types.ts)：前端 LiveEvent/GapRange 小写字段合同。
