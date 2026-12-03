---
title: 10 ClickHouse 存储
date: 2026-12-03
status: 当前实现（as-built）
scope: packets/packet_payloads/protocol_messages 全 schema、TTL migration、批量写入重试、确定性 canonical 查询、raw/PCAP 快照和存储指标
---

# 10 ClickHouse 存储

## 1. 目的、范围与边界

本卷以 [`schema.sql`](../../internal/storage/clickhouse/schema.sql)、[`store.go`](../../internal/storage/clickhouse/store.go) 和 [`query.go`](../../internal/storage/clickhouse/query.go) 为事实依据，描述当前 ClickHouse native TCP 存储。核心读取规则是：**ReplacingMergeTree 后台 merge 不是正确性前提；packet/raw/message 的生产读取必须按业务键和完整确定性排序选择 canonical version。**

- 批量形成、persistence-before-publish 和未确认损失见 [08 Ingestion 与损失核算](./08-ingestion-and-loss-accounting.md)。
- PacketRecord/ProtocolMessage 的产生、身份和 timestamp 见 [09 协议解析与重组](./09-protocol-analysis.md)。
- 已确认 packet 如何进入 live 见 [11 实时传输与缺口恢复](./11-live-delivery.md)。
- 系统限制和共同证据口径见[总规范](../technical-spec.md)与[分册导航](./README.md)。

非目标：任意 SQL 接口、跨表事务、分布式 exactly-once、自动通用 schema 升级、Server 多副本 HA 或 ClickHouse 以外适配器。raw 与 metadata/message 使用独立 TTL，packet 存在不蕴含 raw 仍存在。

## 2. 配置、连接、调用方与公开接口

### 2.1 连接与启动

`Open(Config{Address,Database,Username,Password})` 使用 clickhouse-go/v2 native driver，设置单地址、Auth 和 `DialTimeout=10s`。生产 DSN/环境解析在 Server 入口完成；Migrate 使用 30 秒 context。表名不带 hard-coded database 前缀，实际位于当前连接 Database。

| 环境变量 | 默认/约束 |
| --- | --- |
| `CLICKHOUSE_DSN` / `CLICKHOUSE_ADDRESS` | 二选一提供连接；DSN 当前要求 tcp scheme 和非空 host。 |
| `CLICKHOUSE_DATABASE` | 默认 `kubecap`；DSN path 可覆盖。 |
| `CLICKHOUSE_USERNAME/PASSWORD` | 非空环境值优先于 DSN userinfo。 |
| `CLICKHOUSE_METADATA_TTL` | 默认 168h；必须正且为整小时。 |
| `CLICKHOUSE_RAW_TTL` | 默认 24h；必须正且为整小时。 |

启动顺序为 Open → Migrate → 创建 Ingester/Router；`/readyz` 的 ClickHouse 检查调用 `Ping(ctx)`，nil connection 或 Ping error 都失败。Server 关停等待 controller/ingestion workers 结束后才 Close Store。

### 2.2 Store 接口和调用方

| 方法 | 输入/输出 | 生产调用方 |
| --- | --- | --- |
| `Migrate` | 两个 TTL duration；执行 CREATE/ALTER。 | Server 启动。 |
| `WriteBatch` | packets、raw、messages slices；固定顺序写三表。 | Ingester flush。 |
| `QueryPackets` | PacketFilter；返回 canonical PacketRecord 页。 | packets list/detail。 |
| `QueryMessages` | MessageFilter；返回 canonical ProtocolMessage 列表。 | protocol-messages API。 |
| `ReadRawPacket` | PacketKey；返回 raw 或 ErrRawPacketNotFound。 | 有 viewpayload 的 packet detail。 |
| `StreamRaw` | raw range + callback；只流式输出有 raw 的 selected packets。 | Store 能力/集成测试。 |
| `StreamExport` | raw range + ExportRecord callback；同一查询返回 metadata 与可选 raw。 | PCAP export。 |
| `ExportCoverage` | Total/Missing/Truncated/LinkTypes/MinTime/MaxTime。 | 保留的 Store 方法/测试；不在生产 Router Store interface 中。 |
| `Ping/Close` | readiness/连接释放。 | Server probe/shutdown。 |

## 3. 三表完整物理 schema

### 3.1 共同属性

三表均为：

```text
ENGINE = ReplacingMergeTree             // 无显式 version 列
PARTITION BY eventDate
eventDate Date MATERIALIZED toDate(该行时间戳)
时间戳 DateTime64(9, 'UTC')
TTL <行时间戳> + INTERVAL <整小时> HOUR DELETE
```

`eventDate` 是 materialized 列，不在 INSERT column list 中。所有写入时间先 `.UTC()`，查询扫描后也归一为 UTC。默认 packets/messages 168 小时，raw 24 小时；TTL 以每行 capture/message 时间起算，不是 ingest 时间。

### 3.2 `packets`

**ORDER BY / 业务键：`(sessionID,generation,sequence)`；默认 `TTL eventTime + INTERVAL 168 HOUR DELETE`。**

| 列 | ClickHouse 类型 | Go 来源/含义 |
| --- | --- | --- |
| eventTime | DateTime64(9,'UTC') | PacketRecord.Timestamp.UTC()。 |
| eventDate | Date MATERIALIZED toDate(eventTime) | 分区/materialized，不直接 append。 |
| sessionID | UUID | PacketKey.SessionID。 |
| generation | UInt64 | PacketKey.Generation。 |
| sequence | UInt64 | PacketKey.Sequence。 |
| namespace | LowCardinality(String) | Metadata.Namespace。 |
| workloadKind | LowCardinality(String) | Metadata.WorkloadKind。 |
| workloadName | LowCardinality(String) | Metadata.WorkloadName。 |
| podName | String | Metadata.PodName。 |
| podUID | String | Metadata.PodUID。 |
| nodeName | LowCardinality(String) | Metadata.NodeName。 |
| linkType | UInt16 | capture link type。 |
| direction | LowCardinality(String) | ingress/egress/unknown 等 capture 字符串。 |
| originalLength | UInt32 | Agent original wire length。 |
| capturedLength | UInt32 | 实际 len(captured data)。 |
| ipVersion | UInt8 | 0/4/6。 |
| srcIP | String | 规范化源 IP。 |
| dstIP | String | 规范化目的 IP。 |
| srcPort | Nullable(UInt16) | 无有效端口时 NULL。 |
| dstPort | Nullable(UInt16) | 同上。 |
| transportProtocol | LowCardinality(String) | TCP/UDP/ICMP/ICMPv6 或空。 |
| tcpFlags | Nullable(UInt16) | 9-bit flags；非 TCP/不完整头为 NULL。 |
| layers | Array(String) | gopacket layer type 名。 |
| summary | String | 基础安全 Summary。 |
| detailsJSON | String | 基础非敏感 details/offsets。 |
| parseError | String | decoder error/truncated/unsupported link。 |

### 3.3 `packet_payloads`

**ORDER BY / 业务键：`(sessionID,generation,sequence)`；默认 `TTL eventTime + INTERVAL 24 HOUR DELETE`。**

| 列 | ClickHouse 类型 | Go 来源/含义 |
| --- | --- | --- |
| eventTime | DateTime64(9,'UTC') | RawPacket.Timestamp.UTC()。 |
| eventDate | Date MATERIALIZED toDate(eventTime) | 分区/materialized。 |
| sessionID | UUID | RawPacket.Key.SessionID。 |
| generation | UInt64 | RawPacket.Key.Generation。 |
| sequence | UInt64 | RawPacket.Key.Sequence。 |
| linkType | UInt16 | RawPacket.LinkType。 |
| rawPacket | String | 任意原始字节转为 string；不是 base64 文本列。 |

`storeRaw=false` 时此表部分为空调用并完全跳过。raw 可先因 TTL 消失，而 packets/messages 继续存在。

### 3.4 `protocol_messages`

**ORDER BY / 业务键：`(sessionID,generation,flowID,messageSequence)`；默认 `TTL messageTimestamp + INTERVAL 168 HOUR DELETE`。**

| 列 | ClickHouse 类型 | Go 来源/含义 |
| --- | --- | --- |
| messageTimestamp | DateTime64(9,'UTC') | ProtocolMessage.Timestamp.UTC()。 |
| eventDate | Date MATERIALIZED toDate(messageTimestamp) | 分区/materialized。 |
| sessionID | UUID | 消息触发 PacketKey.SessionID。 |
| generation | UInt64 | 触发 PacketKey.Generation。 |
| sequence | UInt64 | 触发/完成 packet sequence；不是唯一键。 |
| flowID | UInt64 | FNV-64a flow 标识。 |
| messageSequence | UInt64 | 每 flow messageID。 |
| protocol | LowCardinality(String) | HTTP/1.0、HTTP/1.1、DNS。 |
| direction | LowCardinality(String) | 触发 packet 的 capture direction。 |
| requestMessageSequence | Nullable(UInt64) | 配对 request/query messageID；未配对 NULL。 |
| method | LowCardinality(String) | HTTP method。 |
| target | String | full request target，可含敏感 query/userinfo。 |
| httpStatus | Nullable(UInt16) | response status；其他消息 NULL。 |
| dnsQuery | String | 第一个 question name。 |
| dnsType | LowCardinality(String) | 第一个 question type。 |
| dnsResponseCode | LowCardinality(String) | DNS response code 名/RCODE 数字文本。 |
| latencyNs | UInt64 | 配对 response-request capture duration ns。 |
| detailsJSON | String | full protocol details，含 body/headers/身份。 |
| packetSequences | Array(UInt64) | 去重升序关联包序号，可含 FIN。 |

## 4. Migration、TTL 校验与升级限制

### 4.1 当前算法

```text
metadataHours = ttlHours(metadataTTL)  // >0 且 duration % 1h == 0
rawHours      = ttlHours(rawTTL)       // 同上；任一失败，在 DDL 前返回
ddl = embedded schema 替换 168/24 小时字面量
按 schema 顺序 CREATE IF NOT EXISTS packets
                  CREATE IF NOT EXISTS packet_payloads
                  CREATE IF NOT EXISTS protocol_messages
再依次 ALTER packets         MODIFY TTL eventTime + ...
       ALTER packet_payloads MODIFY TTL eventTime + ...
       ALTER protocol_messages MODIFY TTL messageTimestamp + ... DELETE
```

正常共 6 条 statement。新表 CREATE 已带配置 TTL；已有表由 ALTER 更新。任一 Exec 失败立即停止并返回，无回滚，之前 DDL/TTL 修改可保留。raw TTL 与 metadata TTL 没有大小关系约束，只分别要求正整小时。

### 4.2 明确不支持

- 没有 schema version 表、migration history 或 checksum。
- `IF NOT EXISTS` 不会为旧表补齐/修改列，也不会改变 engine、partition 或 ORDER BY。
- 没有通用 ADD/MODIFY COLUMN、数据重写、回滚或跨版本兼容检查。
- 只修改 schema.sql 不构成旧部署升级；旧表可能 TTL ALTER 成功而后续 INSERT/SELECT 因列/键不兼容失败。
- TTL 缩小时，既有符合新条件的数据由 ClickHouse 后续 TTL 机制删除，代码不提供逐行删除进度证明。

后续新增列/键/TTL 语义必须提供显式迁移和真 ClickHouse 测试，不能只依赖这六条语句。

## 5. 批量写入顺序、append 与重试矩阵

### 5.1 一次逻辑 WriteBatch

```text
if packets 非空：  writePart("packets")         -> PrepareBatch/Append columns/Send
if raw 非空：      writePart("packet_payloads") -> PrepareBatch/Append columns/Send
if messages 非空： writePart("protocol_messages")-> PrepareBatch/Append columns/Send
全部成功才返回 nil；任一部分失败立即返回，不执行后续表
```

每个 attempt 都重新 PrepareBatch；每列用 `batch.Column(i).Append(整列 slice)`，顺序与 INSERT column list 一致；`Send` 后返回，defer `Abort` 清理 batch。空表不 Prepare、不计 write call。

所有输入 slice 在重试间复用，业务 key、messageID、timestamp 不变。message `time.Duration` 直接转 uint64 ns；正常 parser 只生成非负 latency，Store 没有额外负值保护。

### 5.2 每表重试

每次非空逻辑表写：首次 + 最多 4 次 retry，共最多 5 个真实 attempts；暂时错误间 backoff 为 25/50/100/200ms。每次 attempt 前先检查 ctx；等待 backoff 也可被 ctx 取消。

| 错误类别 | 是否重试 | 精确条件 |
| --- | --- | --- |
| nil | 已成功，停止 | acceptedRecords 增加本次输入行数。 |
| io.EOF / UnexpectedEOF / ErrClosedPipe | 是 | errors.Is。 |
| ECONNRESET / EPIPE / ECONNREFUSED | 是 | errors.Is。 |
| 任意 `net.Error` | 是 | errors.As，不只 timeout。 |
| ClickHouse `*proto.Exception` | 仅白名单 | codes 159、202、203、209、210、252、319、999。 |
| context.Canceled / DeadlineExceeded | 否 | 即使包装在其他暂时错误链中，也优先判为不重试。 |
| 永久 SQL、其他 exception、其他错误 | 否 | 原错误返回。 |
| 第 5 次仍暂时失败 | 不再重试 | 返回该次错误。 |

没有跨表 retry：raw 重试不会重写 packets；messages 重试不会重写 packets/raw。Ingester 若在新代再次提交同 key，canonical query 负责版本选择。

## 6. 确定性 canonicalization

### 6.1 packets：filter-before-rank

`canonicalPacketRows` 在 packets 内层先应用全部 PacketFilter 数据条件，再计算：

```text
row_number() OVER (
  PARTITION BY sessionID,generation,sequence
  ORDER BY
    eventTime DESC, namespace DESC, workloadKind DESC, workloadName DESC,
    podName DESC, podUID DESC, nodeName DESC, linkType DESC, direction DESC,
    originalLength DESC, capturedLength DESC, ipVersion DESC, srcIP DESC,
    dstIP DESC, srcPort DESC, dstPort DESC, transportProtocol DESC,
    tcpFlags DESC, layers DESC, summary DESC, detailsJSON DESC, parseError DESC
)
外层仅保留 canonicalRank=1
```

因此不符合当前 filter 的较新版本不会遮蔽符合的旧版本；去重跨 eventDate partition 生效。Cursor 和 LIMIT 不在 rank 内，而在 canonical 结果之后应用。

### 6.2 raw canonical 与 selected metadata

raw 内层只应用可选 sessionID/generation，再按包键分区：

```text
PARTITION BY sessionID,generation,sequence
ORDER BY eventTime DESC, linkType DESC, rawPacket DESC
保留 rank=1
```

namespace、时间窗和其他 packet 条件由与 canonical `selected_packets` 的 join 强制。raw CTE 本身不按 from/to 限制，所以同 key 的 canonical raw version 可以来自所选 packet 时间窗外的 raw 行；这是当前重试去重语义，不会改写 packet eventTime。

### 6.3 messages：授权 packet + 全列决胜

1. selected_packets 先按 namespace/session/generation/packet eventTime 条件做 canonical packet 选择。
2. message 候选的触发 `(sessionID,generation,sequence)` 必须在 selected_packets 中；孤儿消息、wrong namespace 或触发 packet 不在时间窗的消息不可见。
3. flowID/protocol/messageTimestamp 条件也在 rank 前应用。
4. 按 `(sessionID,generation,flowID,messageSequence)` 分区，完整 DESC 顺序为：

```text
messageTimestamp, sequence, protocol, direction, requestMessageSequence,
method, target, httpStatus, dnsQuery, dnsType, dnsResponseCode,
latencyNs, detailsJSON, packetSequences
```

5. 外层只留 rank=1。packetSequences 中其他关联包不替代触发 packet 的授权 membership 检查。

## 7. Packet 查询与游标

### 7.1 PacketFilter 完整字段

| 字段 | SQL 语义 |
| --- | --- |
| Namespace | `namespace = {namespace:String}`；Store 本身不强制非空，HTTP 必须提供。 |
| SessionID | UUID 等值。 |
| Generation / Sequence | UInt64 等值。 |
| WorkloadKind / WorkloadName / PodName | 字符串等值。 |
| Protocol | transportProtocol 等值。 |
| Summary | `positionCaseInsensitive(summary,{summary:String})>0`。 |
| IP | srcIP 或 dstIP 等值，二者 OR。 |
| SrcIP / DstIP | 分别等值。 |
| Port | srcPort 或 dstPort 等值，二者 OR。 |
| SrcPort / DstPort | 分别等值。 |
| From / To | 非零时 `eventTime>=From && eventTime<To`，即 `[from,to)`。 |
| Cursor | canonical 后按结果四元组严格 `>`。 |
| Limit | canonical、cursor、ORDER BY 后限制行数。 |

所有用户值均用 named parameters；只有排序、列名、LIMIT 的已归一化整数由固定代码生成。HTTP 另支持 `podName` 作为空 `pod` 时的别名；from/to 接受 Unix 秒或 RFC3339Nano。

### 7.2 排序、limit 与 nextCursor

```text
ORDER BY eventTime ASC, sessionID ASC, generation ASC, sequence ASC
cursor predicate = (eventTime,sessionID,generation,sequence) >
                   (cursor.EventTime,cursor.SessionID,cursor.Generation,cursor.Sequence)
LIMIT normalizeLimit(filter.Limit)
```

Store `normalizeLimit`：0→100，负数→1，>1000→1000。HTTP 默认 200、要求显式 limit 为正整数、cap 1000；默认 to=now、from=to-15min。Store 单独调用时零时间表示不加该边界。

HTTP cursor 是 RawURL-base64 编码的 JSON `PacketCursor{EventTime,SessionID,Generation,Sequence}`；解码要求 SessionID 非空且 EventTime 非零。返回原始 Store 行数等于请求 limit 且非空时给 nextCursor，不额外探测下一页；恰好末页也可能多返回一个 cursor，客户端必须容忍下一页为空。

普通多页查询没有单一跨页数据库 snapshot；并发重写 canonical version/新行时，keyset cursor 只提供顺序条件，不提供跨页同一时点隔离。StreamExport 的快照保证不能套用到多次 QueryPackets 调用。

## 8. Protocol message 查询

`MessageFilter` 完整字段为 Namespace、SessionID、Generation、FlowID、Protocol、From、To、Limit；Store 强制 Namespace 非空。

- selected packet 与 message 自身都应用 `[from,to)`：分别是 packet eventTime 和 messageTimestamp。
- flowID/protocol 为等值，均在 message canonical rank 前。
- 最终顺序 `(messageTimestamp,sessionID,generation,flowID,messageSequence)` ASC。
- limit 使用同一 Store normalize 规则；HTTP 默认 200/cap1000/默认最近 15 分钟。
- 没有 message cursor 或 nextCursor；需要更多结果必须另改时间/过滤条件。
- namespace 不是 API 返回后的唯一防线，而是 SQL selected_packets 的候选条件。

## 9. Raw 查询、顺序与错误

### 9.1 raw range 公共校验

`ExportCoverage`、`StreamRaw`、`StreamExport` 都要求：

```text
namespace != ""
sessionID != ""
from/to 均非零且 from < to
cursor == nil
limit == 0
generation 可选
```

其他 PacketFilter 字段仍可通过 selected_packets 生效，但生产 PCAP HTTP 只传 namespace/session/from/to/可选 generation。

### 9.2 `ReadRawPacket(key)`

- 以 session/generation 构造 canonical packets 和 payloads，再限定 sequence。
- raw 与 metadata `INNER JOIN`，孤儿 raw 不可读。
- 返回 Timestamp/LinkType/Data 来自 raw，OriginalLength 来自 canonical packet metadata。
- 无行返回包装 `ErrRawPacketNotFound`，其他 scan/query 错误另行包装。
- Store 方法自身没有 namespace 参数。HTTP detail 先在同授权 namespace 精确找到 packet，再调用本方法；直接 Store 调用方必须自行提供授权边界。

### 9.3 `StreamRaw`

只 emit 有 raw 的 selected packet；缺 raw metadata 不产生记录。返回 raw timestamp/link/bytes 和 metadata OriginalLength，顺序为：

```text
(raw.generation, raw.sequence, raw.eventTime, raw.sessionID) ASC
```

scan/iterate/callback error 都停止并返回，callback error 保留 errors.Is 链。

## 10. ExportCoverage 与单查询 StreamExport 快照

### 10.1 保留的 coverage 查询

`ExportCoverage` 独立查询 canonical selected packets/payloads：

| 字段 | 计算 |
| --- | --- |
| Total | selected metadata packet 数。 |
| Missing | selected key 不在 canonical payload key 集合中的数量。 |
| Truncated | 任一 metadata `capturedLength<originalLength`。 |
| MinTime/MaxTime | selected metadata eventTime 最小/最大。 |
| LinkTypes | 与 selected key 相连的 canonical raw linkType 去重排序；不包含仅 metadata 的 link type。 |

生产 Router interface 不包含 ExportCoverage，HTTP export 不执行独立 preflight。不能用该方法的 LinkTypes 代替生产导出对 metadata/raw 双方 link type 的逐条检查。

### 10.2 `StreamExport`

生产快照使用**一个 SQL query**同时定义 selected_packets 和 canonical_payloads：

```text
selected_packets LEFT JOIN canonical_payloads ON 完整包键
SETTINGS join_use_nulls=1
ORDER BY packet.generation, packet.sequence, packet.eventTime, packet.sessionID ASC
```

- 每个 canonical metadata packet 都 emit；raw 缺失时 `ExportRecord.Raw=nil`，metadata 不因 INNER JOIN 丢失。
- SELECT 的 packet 部分只含 timestamp/key/linkType/originalLength/capturedLength；不是完整 PacketRecord 列集。
- raw timestamp/linkType/rawPacket 三者都非 NULL 才构造 Raw；Raw.Key 强制采用 packet Key，OriginalLength 取 packet metadata，Timestamp 使用 raw timestamp。
- `Packet.Metadata.SessionID` 补为 key.SessionID，其他未 SELECT 的 metadata 不从该精简快照恢复。
- query/scan/iterate/emit 错误均返回；emit 可中止迭代。

HTTP PCAP 在同一迭代中重新计算 Missing/Truncated、校验 key/order/link type 并写临时 spool，成功前不提交 200。PCAP 文件格式和资源限制属于相邻导出模块；本卷只保证 Store 快照内容。

## 11. 指标、安全与敏感数据

### 11.1 已接线 ClickHouse 指标

| 指标 | 语义 |
| --- | --- |
| `kubecap_clickhouse_write_calls_total{table}` | 每个非空表的逻辑 WriteBatch 部分调用一次。 |
| `kubecap_clickhouse_write_attempts_total{table,result}` | 每个真实 attempt，result=success/failure；retry 会增加多个。 |
| `kubecap_clickhouse_accepted_records_total{table}` | 逻辑表写成功后增加输入行数；重复重试/重复业务 key 也计数，不是 canonical unique rows。 |

RegisterMetrics 预置 packets 的 accepted/calls 和 success/failure attempts 基线；其他 table/result 在首次 label 使用时出现。admin `/metrics` 是独立无认证明文 Pod-IP 监听器，label 不含 namespace、identity、target、payload 或 SQL。

**未接线声明：**`kubecap_clickhouse_batch_size` 和 `kubecap_clickhouse_write_latency_seconds` 虽由 observability.Metrics 声明，但 Store/Ingester 生产路径没有调用 `ObserveClickHouseBatch`。单测手工调用只证明 histogram 渲染，不能把零观测解释为实际 batch/latency。

### 11.2 数据与查询安全

- packet details 只含基础元数据；message target/full details 和 raw 可含秘密，数据库和 DSN 属敏感边界。
- 所有用户过滤值使用 named parameters，无任意 SQL 输入接口。
- HTTP packets/messages 先 SAR `viewtraffic`，再按 `viewpayload` 决定 full/redacted；raw detail 还需 viewpayload，live 永远脱敏。
- Message namespace 通过 selected_packets 下推；ReadRawPacket 的无 namespace API 只能由已完成授权 packet 查询的调用方使用。
- Store 错误在普通 HTTP API 映射为通用 503；raw 非 not-found 错误为通用 500，不返回 SQL 文本。

## 12. 端到端示例

同一代 key `(s,7,3)` 因写重试出现两个 packet 版本：旧版本 eventTime=T、summary=`old`，新版本 eventTime=T+1s、summary=`new`；raw 也有两份不同 eventTime/Data。

1. packets 查询先按 namespace/session/time 等条件过滤所有版本，再按完整 DESC 排序选 eventTime 较新的 `new`；即使两版本跨 eventDate partition，也只返回一个 key。
2. raw canonical 独立选 eventTime/linkType/rawPacket 决胜版本，再与 selected packet 按完整 key join；wrong namespace selected packet 为空，raw 即使存在也不可读。
3. 若所选时间窗只含 T 而新版本 T+1s 在窗外，filter-before-rank 会选择符合窗口的旧版本，而不是先选新版本再把它过滤成空。
4. StreamExport 对同一 key LEFT JOIN canonical raw；raw 缺失也 emit metadata，由 PCAP 层计 Missing。输出顺序是 generation/sequence/eventTime/sessionID，不是普通 packet 查询的 eventTime 优先顺序。
5. 若 messages 表写失败而 packets/raw 已接受，Ingester 整批计 write loss；重试/后续写复用 key，读取仍通过上述 canonicalization 避免依赖 merge。

## 13. 测试与九个真实 ClickHouse integration 场景

### 13.1 Unit、CI 与 Kind

[`store_test.go`](../../internal/storage/clickhouse/store_test.go) 覆盖暂时/永久/取消重试、真实 attempt 指标、TTL 非法值、六条 DDL 顺序、Ping、raw filter 校验、summary 参数化、message 全列 canonical order 和 limit normalization。`go test ./...` 默认不运行 integration tag；CI integration job显式运行 `go test -tags=integration ./... -count=1 -timeout=20m`。

GitHub Actions run `46926038596` 在 `3d9b72e` SUCCESS，四个 job全部通过，其中包含以下九个真容器场景。Kind 还覆盖 storeRaw=false 的 metadata 保留/export 409、跨 link type export 冲突、ClickHouse outage 新 drop 与恢复后 Written/API 可见。30 分钟 acceptance/90 秒 overload 是独立 Kind 运行，不是每次 CI job。

### 13.2 integration harness

[`integration_test.go`](../../internal/storage/clickhouse/integration_test.go) 是唯一直接带 `integration` build tag 的测试文件；仓库没有 `tests/integration` 目录。每场景启动 `clickhouse/clickhouse-server:25.8` testcontainer，同时等待 native 9000 和 HTTP 8123 `/ping`，startup timeout 120 秒，测试结束 Terminate。

| # | Test | 具体场景 |
| ---: | --- | --- |
| 1 | TestBatchRoundTripAndCoverage | 重复 WriteBatch 后 canonical query 只一条，精确 key/raw round trip；accepted packet/raw 各记录两次实际接受。 |
| 2 | TestProtocolMessageBatch | HTTP/DNS 双向字段、request association、123456789ns/42ms latency、packetSequences、重复写、QueryMessages 和 wrong-namespace 隔离。 |
| 3 | TestProtocolMessageCanonicalOrderBreaksEveryColumnTie | STOP MERGES 下对 timestamp、packet sequence、protocol、direction、request seq、method、target、HTTP status、DNS query/type/response、latency、details、packetSequences 每列构造正逆序版本，验证 canonical winner。 |
| 4 | TestProtocolMessageFiltersSelectVersionsBeforeCanonicalRanking | protocol、message/packet time 和 namespace 条件先选择匹配版本，再 canonical rank。 |
| 5 | TestPacketFiltersAndCursor | Session/generation/workload/pod/protocol/either IP+port/time、两页 cursor、四个 source/destination 子场景，以及 namespace SQL 注入字符串无结果。 |
| 6 | TestPacketSummaryFilterPrecedesCanonicalLimitAndCursor | summary 大小写包含先于 limit/cursor，首条不匹配不遮蔽后续匹配。 |
| 7 | TestCanonicalDedupAcrossPartitionsAndPages | 跨日重复 key 的 canonical 版本、分页、coverage、raw stream 和 ReadRawPacket 都选同一版本。 |
| 8 | TestExportCoverageAndRawStream | 单/全 generation total/missing/truncated/link types/time bounds；StreamExport metadata+nullable raw；raw 顺序/内容/UTC、wrong namespace、callback error、missing/orphan raw not found。 |
| 9 | TestMigrateTTLAndOrderKeys | 三表 ReplacingMergeTree、eventDate partition、order keys、正确时间列 TTL；168h/24h 改为 72h/3h 后仍正确。 |

### 13.3 证据限制

- 真容器验证固定 ClickHouse 25.8；其他版本、外部生产拓扑和旧 schema 实际升级均 NOT VERIFIED。
- Linux kernel matrix、Wireshark、真实 uninstall 和真实 CA rotation NOT VERIFIED。
- 集成测试中的 STOP MERGES 证明读取不依赖及时 merge，不证明后台 merge 永不运行或物理重复不存在。
- 性能 accepted delta、API/UI counters 对账属于指定最终 Kind 运行，不能扩展成任意并发写入的跨页 snapshot 或多表事务证明。

## 14. 已知限制与后续修正

| 项 | 当前行为 | 后续要求 |
| --- | --- | --- |
| 非原子三表 | 固定 packets→raw→messages，失败可留下前缀表行。 | 保持保守 loss 与 canonical read；强事务需独立设计。 |
| migration 面窄 | 只有 CREATE IF NOT EXISTS/MODIFY TTL，无通用列/键/engine/partition 升级。 | 新 schema 必须写显式迁移、版本兼容和真容器回归。 |
| raw canonical 时间窗 | raw 决胜版本可来自 selected packet 时间窗外。 | 维护者不得把 raw eventTime 当 packet filter 边界；变更需重建一致性测试。 |
| 普通分页无总快照 | 每次 QueryPackets 独立执行；nextCursor 只是位置提示。 | 客户端容忍空页/并发变化；需要 snapshot 时使用专门单查询接口。 |
| coverage 与生产导出不同 | ExportCoverage.LinkTypes 只看 raw，生产不调用它做 preflight。 | 不要互换两种算法；如需 preflight，另定义与 StreamExport 同快照合同。 |
| 观测缺口 | batch size/write latency histograms 未接生产；accepted 不是 unique。 | 后续接线须增加生产路径测试，不能用测试手工调用替代。 |
| 敏感数据保留 | full target/details/raw 可入库；raw 默认 24h 并非即时擦除。 | 部署者保护数据库/凭据并审查 TTL、备份和授权。 |

## 15. 一手源码与相邻参考

- [`internal/storage/clickhouse/schema.sql`](../../internal/storage/clickhouse/schema.sql)：三表权威 DDL。
- [`internal/storage/clickhouse/store.go`](../../internal/storage/clickhouse/store.go)：Open/Migrate、WriteBatch、列 append、retry 和指标。
- [`internal/storage/clickhouse/query.go`](../../internal/storage/clickhouse/query.go)：canonical SQL、filters/cursors、raw、coverage 和 StreamExport。
- [`internal/serverapi/packet_handlers.go`](../../internal/serverapi/packet_handlers.go)：HTTP 默认、cursor 编解码、授权和 raw detail 错误映射。
- [`internal/serverapi/router.go`](../../internal/serverapi/router.go)：生产 Store interface 不含 ExportCoverage。
- [`internal/observability/metrics.go`](../../internal/observability/metrics.go)：声明指标和 label 归一化。
