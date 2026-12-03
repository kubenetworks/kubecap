---
title: 09 协议解析与重组
date: 2026-12-03
status: 当前实现（as-built）
scope: 基础包解码与字段偏移、flow 身份和方向、TCP 重组与共享预算、HTTP/1.x/DNS 解析关联、消息身份时间和解析降级
---

# 09 协议解析与重组

## 1. 目的、范围与边界

本卷描述一个 capture incarnation 内，`capture.Packet` 如何变为可持久化的 `PacketRecord` 和零个或多个 `ProtocolMessage`。实现优先保留基础包证据：应用协议无法识别、重组超限或后续消息 malformed 时，不撤回基础 packet/raw，也不伪造未完成消息。

- 调用位置、batch 和持久化顺序见 [08 Ingestion 与损失核算](./08-ingestion-and-loss-accounting.md)。
- 三表字段与消息 canonical key 见 [10 ClickHouse 存储](./10-clickhouse-storage.md)。
- live 只发布已持久化且脱敏的 packet，不直接流式发布 parser message；见 [11 实时传输与缺口恢复](./11-live-delivery.md)。
- 全局身份和敏感数据规则见[总规范](../technical-spec.md)及[分册导航](./README.md)。

当前范围是 Ethernet/Linux cooked v1、IPv4/IPv6、TCP/UDP/ICMP/ICMPv6、TCP 上的 HTTP/1.0/1.1 与 DNS、UDP DNS。非目标包括 TLS 明文解密、HTTP/2/HPACK、gRPC、任意 Wireshark dissector、跨 Session 共享 TCP 字节流，以及对 tunnel/Upgrade 后内容的继续解析。

## 2. 公开类型、调用方与数据流

### 2.1 主要接口

| 接口/类型 | 输入与输出 | 当前调用方 |
| --- | --- | --- |
| `DecodePacket(capture.Packet, SessionMetadata)` | 返回保留 capture 身份、metadata、长度、网络/传输字段和 DetailsJSON 的 PacketRecord。 | Ingester consumer 每包一次。 |
| `Segment` | ConnectionID、内部 Direction、TCP sequence、SYN/FIN/RST、packet sequence/timestamp、Data。 | Ingester 对每个具备完整 TCP 身份的记录调用 AcceptSegment。 |
| `ApplicationMessage` | Protocol、Summary、Timestamp、Latency、full/redacted DetailsJSON、PacketSequences。 | Reassembler 返回，Ingester 转 ProtocolMessage。 |
| `ParseHTTP1(data)` | 单条完整 HTTP/1.x 消息的便利入口；不完整或多消息返回错误。 | 主要为测试/直接调用；生产使用增量 parser。 |
| `ParseDNS(data,tcp)` | 解析一个 UDP payload，或一个带 2 字节长度前缀且长度完全匹配的 TCP DNS frame。 | 测试及 TCP 检测；生产 UDP 使用 AcceptDNSDatagramAt。 |
| `NewReassemblerWithBudget` | per-flow 限制加 Server-owned ReservationBudget。 | 每个 capture incarnation 一个实例。 |
| `AcceptSegment/HasConnection/Close` | TCP 输入、incarnation 存在性、Session 资源释放。 | 生产热路径/方向判定/代结束。 |
| `AcceptDNSDatagramAt` | UDP DNS datagram、方向、packet key 序号和 capture time。 | 生产 UDP 非空 payload。 |
| `Accept` | 旧单向 client-to-server 兼容入口。 | 兼容测试；不是生产双向入口。 |

### 2.2 每包处理顺序

```text
capture.Packet
  -> DecodePacket
       -> PacketRecord + transient TCPSequence/SYN/FIN/RST/ApplicationPayload
  -> connectionTracker.connectionForWithPresence(record, reassembler.HasConnection)
       -> 不是完整 TCP/UDP 五元组：无应用消息
       -> TCP：Reassembler.AcceptSegment
       -> UDP 且 payload 非空：先完整 DNS decode，再 AcceptDNSDatagramAt
  -> record.ApplicationPayload = nil
  -> append packet/raw/messages 到同一个 ingestion batch
```

解析器返回的 `ApplicationMessage.Timestamp` 为零时，Ingester 回退到当前触发 packet 的 capture timestamp。消息 full details 中的 `flow_id/message_id/request_message_id` 被提取为存储索引字段；Ingester 持久化 `FullDetailsJSON`，不是直接持久化 parser 的 redacted JSON。

## 3. 基础 packet decoder

### 3.1 保留字段与 link type

Decode 一开始就设置：

- `(SessionID,Generation,Sequence)`、完整 SessionMetadata、capture Timestamp、LinkType、Direction；
- `OriginalLength=p.OriginalLength`；
- `CapturedLength=uint32(len(p.Data))`，不是相信 Agent 另报值；
- 初始 `Summary="Packet"`；返回前通过 defer 生成 DetailsJSON。

| LinkType | decoder | 不支持/失败行为 |
| --- | --- | --- |
| 1 | gopacket Ethernet | 正常进入 layers/network/transport 提取。 |
| 113 | gopacket Linux SLL v1 | 同上。 |
| 其他 | 无 | `parseError="unsupported link type N"`；仍保留身份、时间、长度和 frame details。 |

gopacket ErrorLayer 的错误文本优先成为 ParseError；没有 ErrorLayer 但 `Metadata().Truncated` 时为 `packet truncated`。应用 parse 失败不会改写这个基础错误，也不会阻止 raw 保存。

### 3.2 网络、传输和 Summary

- IPv4/IPv6 地址经 `net.IP.String()` 规范化；IPVersion 分别为 4/6。
- TCP/UDP 类型可识别但 `Contents` 分别短于 20/8 字节时，不填 ports、TCP flags、sequence 或 application payload；已经有效的 IP 字段仍保留。
- TCP flags 归一化为 uint16 的 9-bit 集合；UDP/ICMP 不伪造 TCP flags，ICMP/ICMPv6 没有 ports。
- Summary 从 `Packet` 变为 transport 名；有 src/dst IP 后为 `<Protocol> <source> -> <destination>`。有 port 时用 `net.JoinHostPort`，所以 IPv6 endpoint 带方括号。
- 基础 Summary/DetailsJSON 不包含 HTTP target、headers、body 或其他应用字节。

| Flag | 值 | Flag | 值 |
| --- | ---: | --- | ---: |
| FIN | 0x001 | ACK | 0x010 |
| SYN | 0x002 | URG | 0x020 |
| RST | 0x004 | ECE | 0x040 |
| PSH | 0x008 | CWR | 0x080 |
| NS | 0x100 |  |  |

## 4. DetailsJSON 与绝对 byte offsets

### 4.1 数据结构

```text
{
  "frame": {
    "value":"Captured frame", "offset":0, "length":len(captured),
    "capturedLength":N, "originalLength":M, "linkType":L
  },
  "layers": [{"value":layerType,"offset":O,"length":N}, ...],
  "network": {
    "protocol":"IPv4|IPv6",
    "source":      {"value":IP,"offset":O,"length":4|16},
    "destination": {"value":IP,"offset":O,"length":4|16}
  },
  "transport": {
    "protocol":"TCP|UDP|ICMP|ICMPv6",
    "sourcePort":      {"value":P,"offset":O,"length":2},
    "destinationPort": {"value":P,"offset":O+2,"length":2},
    "sequence":        {"value":SEQ,"offset":O+4,"length":4},   // TCP
    "flags":           {"value":FLAGS,"offset":O+12,"length":2} // TCP
  }
}
```

不存在的 network/transport 字段不出现在对象中。所有 offset 都是相对 captured frame 起点的绝对偏移，供同一 captured raw 的 HexView 高亮；不是相对 IP/TCP layer，也不指向未捕获的 original bytes。

### 4.2 当前定位算法

1. frame 固定 offset=0、length=`len(data)`。
2. 遍历 `decoded.Layers()`，用 `LayerContents()` 的长度作为 layer length。
3. 从单调 cursor 开始，以 `bytes.Index(data[cursor:], contents)` 找内容；找不到再在整个 data 中找；仍找不到或 contents 为空时保留 cursor 作为 offset。
4. 记录每种 `LayerType` 的最近 offset，并把 cursor 推进到至少 `offset+len(contents)`。
5. IPv4 地址相对 IP layer 的 source/destination 偏移为 12/16；IPv6 为 8/24。TCP/UDP ports 和 TCP sequence/flags 按上表从 transport layer 起点计算。

典型无选项 Ethernet/IPv4/TCP 帧：Ethernet `[0,14)`、IPv4 `[14,34)`、TCP `[34,54)`、IPv4 source `[26,30)`、TCP source port `[34,36)`。

**限制：**layer 定位依赖内容搜索，不是 decoder 直接提供的原始起止范围。重复/空 contents 或非常规封装可能产生启发式 offset；修改 decoder 或 VLAN/扩展头支持时必须增加真实 byte-range 回归，不能只检查字段值。

## 5. Flow 身份与方向

### 5.1 参与条件与 canonical key

只有同时具备 src/dst IP、src/dst port 且 TransportProtocol 为 TCP/UDP 的记录参与应用连接。canonical connection key 为：

```text
transport + endpointLow + endpointHigh
endpoint 比较：先按规范化 IP 字符串字典序，再按 uint16 port 数值
```

`stableConnectionID` 使用 FNV-64a，依次写入：

```text
transport bytes, 0x00,
low.ip bytes, 0x00, low.port uint16 big-endian,
high.ip bytes, 0x00, high.port uint16 big-endian
```

端口固定占 2 字节；上面的伪代码仅用于展示字段顺序。FlowID 不包含 SessionID/generation；隔离由每代独立 Reassembler/flow map 提供。FNV-64a 不是抗碰撞身份系统，当前 map 没有二次 endpoint 比较，理论碰撞会在同一代合并状态，这是现有限制。

### 5.2 SYN orientation 与 midstream

- 新 TCP SYN 在 tracker 无状态且 Reassembler 无现存 incarnation 时创建 orientation；初始 canonical low/high 后，无 ACK 的 SYN 令 source=client、destination=server，SYN+ACK 则反转以匹配握手。
- midstream 无 SYN 不创建 tracker orientation，默认 canonical low endpoint 为 client；另一端为 server-to-client。
- 已有 reassembly incarnation 时 late SYN 不反转方向；过期流不再阻止新握手建立方向。
- tracker 每代最多 65,536 个 SYN orientation；纯 midstream/UDP 不占 tracker entry。纯 ACK 且无 data/FIN/SYN 也不创建 Reassembler flow。
- RST 删除 tracker orientation；双方 FIN 都出现后删除。Reassembler 另有独立 65,536 flow 上限，超限报告 `reassembly_limits_total{resource="connections"}`。
- 内部 Direction 只用于两个 TCP 序号空间和应用关联。最终 `ProtocolMessage.Direction` 是使消息返回的 capture packet 的 `ingress/egress/unknown`，不是 client/server 标签。

## 6. Reassembler 状态、并发与共享预算

### 6.1 所有权和锁

每个 capture incarnation 有独立 Reassembler、flow map 和 expiry heap；整个 Ingester 共享一个并发安全 ReservationBudget。即使两个 Session 数值 FlowID 相同，也不共享 flow state。

- 一个 Reassembler 的 `mu` 串行 Accept、AcceptSegment、HasConnection、DNS 和 Close。
- `reserve` 在该锁下检查本 flow、本 Reassembler 数值 used 和共享 ledger；共享 ledger 自有 mutex。
- Ingester connection tracker 只由本代 consumer 使用，没有独立锁。
- 代结束 `Close()` 遍历并释放本代全部 reservations，不影响其他 Session。
- `Accept` 兼容路径设置 `legacy=true`；其 metadata reservation/release 被绕过。生产 `AcceptSegment/AcceptDNSDatagramAt` 路径使用完整 metadata 记账，不能用旧入口测试结果替代生产预算证明。

### 6.2 固定资源常量

| 项 | 当前值 | 可配置性 |
| --- | --- | ---: |
| 每 flow logical reservation | 1 MiB | 固定 DefaultPerFlowLimit；构造器可注入测试值。 |
| Server 共享 ledger | 512 MiB | 生产 NewIngester 固定默认；不是 env。 |
| 每 Reassembler connections | 65,536 | 固定；测试可改内部值。 |
| idle expiry | 2 分钟 | 固定。 |
| outstanding HTTP requests | 128/flow | 固定。 |
| outstanding DNS queries | 256/flow | 固定。 |
| correlation entry / packet provenance / detection range / pending base | 256 / 16 / 24 / 64 bytes | 固定逻辑记账常数。 |

### 6.3 记账公式

pending entry 的 charge 为：

```text
len(data)
+ 64
+ 16 * len(packetSequences)
+ 24 * max(0, len(spans)-1)
```

另外：

```text
每个新 detection range                       = 24
每个唯一 packet provenance                  = 16
每个 HTTP outstanding request               = 256 + len(method) + len(target) + len(redactedTarget)
每个 DNS outstanding query                  = 256 + len(question)
HTTP header/body/chunk line、DNS payload     = 实际保留字节
```

`reserve(flow,count)` 同时要求 count 非负、per-flow/global 配置非负、该 flow 有余量、本 Reassembler 有余量，并成功增加共享 ledger。失败会报告 flow 或 memory limit；调用方随后 disable 当前 flow 并释放已保留的应用状态。

这是逻辑字节预算，不是完整 Go heap/RSS 测量；slice 容量、map/heap 对象、parser 库内部对象和临时分配不都被公式覆盖。`reassembly_memory_bytes` 只反映 ledger，不应单独用作 RSS 证明。

## 7. TCP range、重传、FIN/RST 与 expiry

### 7.1 序号和 pending 区间

每个方向有独立 `cursor`、`pending map[start]pendingSegment` 和 end-to-start 索引。SYN 首包把 cursor/sequence 推进到 `TCPSequence+1`；无 SYN 的首个方向数据以当前 sequence 初始化 cursor。

```text
relative = int64(int32(sequence - cursor))   // 按 uint32 wrap 的相对位置
relative < 0：裁掉 cursor 之前已消费前缀；全部被覆盖则不产生新 pending
对现有 pending 区间排序并求新输入的 uncovered 子区间
只对 uncovered 字节复制、建 span 并收费
相邻 left/new/right 合并；packetSequences 去重排序
只有 pending[cursor] 连续可消费；drain 后释放 pending charge，再交 parser
```

重传和重叠不会重复产生应用字节；只有真正贡献新字节的 packet 才通过对应 span 留下 provenance。很多 disjoint ranges 被后续包桥接时，spans 保留各自 packetSequences，避免丢失包关联。

### 7.2 FIN/RST 状态机

| 输入/状态 | 当前行为 |
| --- | --- |
| RST | 无条件 removeConnection；释放两个方向、outstanding correlation 和 expiry entry，不再解析。 |
| FIN 首次出现 | 记录 `finSequence=sequence+len(data)` 和 FIN packet sequence；乱序 FIN 可先到，只有 cursor 到 FIN 且 pending 清空才关闭该方向。 |
| close-delimited HTTP response | FIN 到达且数据连续时完成消息，并把 FIN packet 加入最后一条完成消息的关联。 |
| 不完整 fixed/chunked HTTP 或不完整 DNS frame | FIN 不伪造消息；释放该方向缓冲，未完成 HTTP request 从 outstanding queue 取消。 |
| 双方 direction 都 closed | 删除整个 flow，释放 reservation/heap。 |
| disabled/upgraded flow | 不再解析数据，仍推进 cursor、记录 FIN，并在双方关闭后删除；RST 始终有效。 |

### 7.3 lazy expiry

活动正常 flow 的每次 AcceptSegment/UDP DNS 更新同一个 heap entry 为 `now+2min`，不会每包新增 heap 项。到期检查在 `Accept`、`AcceptSegment`、`HasConnection`、`AcceptDNSDatagramAt` 入口执行，删除所有 `deadline<=now` 的 flow。

没有后台 sweeper；完全无后续调用时，到期本身不会主动释放，最终依赖 Session Close。disabled TCP 后续数据不刷新 deadline；有效 UDP DNS 入口则在 disabled 检查前 touch，因此 disabled UDP flow 可被后续有效 datagram 刷新，这是当前路径差异。

## 8. 协议检测、歧义与 disable 语义

### 8.1 TCP 检测

每个方向先保留 detection bytes/ranges/provenance，同时推进三类判定：

- HTTP response：精确检查 `HTTP/1.0 ` 或 `HTTP/1.1 ` 前缀。
- HTTP request：首行必须恰为 method/target/`HTTP/1.0|1.1` 三段，method 是合法 token，target 不含控制/空格/DEL；支持自定义 token method。
- TCP DNS：前两字节 big-endian length 至少 12，header 通过 count/QR/rcode/最小长度 plausibility，完整 frame 还必须真正 ParseDNS 成功。

任一方向确认协议后，flow 级 protocol 固定，并把两个方向已缓存 detection 按原 ranges 激活到 parser。请求/response 类型由 start line 检测，不因 canonical client/server 标签而强行决定。所有候选都无效才 `protocolNoMatch`；尚未收集到足够证据时保持 unknown，不产生消息。检测不是按 80/53 等端口直接声明协议。

### 8.2 disable 的边界

内存、flow slot、correlation 超限或增量 parser malformed 会：

1. 保留本调用中已经完成并返回的合法前缀消息；
2. 释放两个方向 pending/detection/parser buffer 和 outstanding HTTP/DNS charges；
3. 标记 `disabled=true`、`protocol=protocolNoMatch`；
4. 后续不再猜测关联，但仍跟踪 FIN/RST/expiry；
5. 不影响其他 flow，也不影响基础 packet/raw 持久化。

达到 128 个未终结 HTTP request 或 256 个未回应 DNS query 时 disable，而不是逐出最旧上下文后猜测。UDP malformed DNS 在加锁和分配 flow 前返回，因此不留下状态；TCP DNS 可在已完成前缀后遇 malformed suffix，此时前缀消息保留、flow disable。

## 9. HTTP/1.x framing 与关联

### 9.1 增量 framing

parser 每方向保存 current message、header/body/chunk line、body kind、packet set 和首段 timestamp。支持：

- `Content-Length` 固定 body，收满才完成；
- chunked size/extensions、chunk data、CRLF 或当前接受的 LF 终止、trailers；
- response 无明确长度时 close-delimited，等待 FIN；
- Go `http.ReadRequest/ReadResponse` 得出的 no-body 规则，HEAD response 使用配对 request method 作 hint；
- 同一连续流中的多条消息和 pipelining；
- header 结束接受 CRLFCRLF、LFLF，以及当前代码列出的混合空行形式。

合法前缀消息完成后，如果同 segment 的后续 header/body/chunk malformed，已完成事件不撤回，但 flow disable。`ParseHTTP1` 便利入口则要求整个输入恰好一条完整消息，与生产流式入口的多消息能力不同。

HTTP 101 Upgrade，以及配对 CONNECT 的 2xx response，完成该 response 后调用 `switchToOpaque`：释放 parser/correlation 状态、清 disabled 并标 upgraded，后续 tunnel bytes 不进入 HTTP body。

### 9.2 request/response correlation

- 每 flow `nextMessageID` 单调递增。
- request 在 header 成功解析时立即注册 messageID 并进入 outstanding FIFO；body 尚未收完也已有 ID。
- response 创建时取得当前最早 outstanding request 作 hint；response message 的 `request_message_id` 指向该 ID。
- 1xx early response 可关联尚未完成的 request，且不结束 outstanding；最终 response（非 1xx，含 101）结束该 request。
- request 最后完成时复用 header 阶段 ID，因此 early response 和随后完成的 request 能互相看到同一身份。
- 未配对 response 仍获得新 messageID 并保存，但没有 requestMessageSequence；不会伪造 request ID。
- 不完整 request 在 FIN 清理时取消 outstanding，但已消费 messageID 不回滚，后续 ID 可以有洞。

### 9.3 full 与 redacted 输入

| 内容 | request | response |
| --- | --- | --- |
| full details | kind/method/target/http_version/host/headers/body/body_bytes，可选 trailers | kind/http_version/status/status_text/headers/body/body_bytes，可选 trailers 和 request method/target |
| parser redacted details | 去 query/fragment/userinfo 的 target、删敏感 headers、无 body、保留 body_bytes | 同类脱敏，关联 request target 也脱敏 |
| 身份注入 | 两种 JSON 都加入 flow_id/message_id | 另可有 request_message_id |

Parser summary 使用 redacted target。Ingester 最终从 full JSON 提取完整 Method/Target/HTTPStatus 并保存 full DetailsJSON；数据库因此是敏感边界。HTTP API 在无 `viewpayload` 时再次递归脱敏，live packet 永远脱敏。Parser 自带 RedactedDetailsJSON 不是 Ingester 当前选择写入的字段，不能据此声称数据库只存脱敏内容。

敏感 header 集合为 Authorization、Proxy-Authorization、Cookie、Set-Cookie、X-API-Key、API-Key、X-Auth-Token、X-Access-Token、X-CSRF-Token，大小写不敏感。

## 10. DNS UDP/TCP 与 FIFO correlation

### 10.1 wire framing 和详情

- UDP：整个 UDP ApplicationPayload 作为一个 DNS message 解析；空 payload 不调用 parser。
- TCP 单消息 ParseDNS：至少 2 字节前缀，`length>=12`，且输入总长必须恰为 `length+2`。
- TCP stream：前缀和 payload 可跨 segment；缓存到 length 收满，再解析一个 frame，随后继续同流下一 frame。prefix/payload 不完整遇 FIN 不产生消息。
- 解码经 gopacket DNS；解析器 recover malformed 导致的 panic 并返回 error。

details 字段为 `id,response,opcode,authoritative,truncated,recursion_desired,recursion_available,response_code,questions,answers,authorities,additionals`。question 含 name/type/class；RR 含 name/type/class/ttl/data_base64，并按类型提供 data：A/AAAA、NS/CNAME/PTR、TXT、MX、SRV 有专门格式，其他类型 data 也是 base64。已知 response code 映射为名称，未知值为 `RCODE<n>`；零计数 STATUS/NXRRSET 等标签仍有已分诊覆盖/维护项。

### 10.2 query/response 配对

每个合法 query 和 response 都分配 messageID。query 保存：

```text
key = 16-bit transaction ID（ID=0 合法）
value = FIFO queue[{messageID, question="name type", internal direction, timestamp, charge}]
```

response 在同 flow、同 transaction ID 的 queue 中选择第一个方向与 response 相反的 query；重复 ID 按 FIFO 消耗。不会跨 FlowID/Session/generation 配对。匹配后：

- response details 加 `request_message_id` 和 `request:{query:...}`；
- 释放该 query 的 reservation；
- 未匹配 response 仍保存，没有 requestMessageSequence；
- ProtocolMessage.DNSQuery/DNSType 只取第一个 question，DNSResponseCode 取 details.response_code。

## 11. 消息身份、时间、包关联与 latency

### 11.1 身份

```text
packet key         = (sessionID,generation,sequence)
message unique key = (sessionID,generation,flowID,messageSequence)
ProtocolMessage.Key = 使消息完成/被返回的当前 packet key
```

`Key.Sequence` 不是消息唯一键；同包多条消息共享该 sequence，而 messageSequence 不同。flowID/messageID 同时注入 full/redacted JSON，供 Ingester 转换。消息 packetSequences 是重组涉及的全部 packet sequence 去重升序数组，可含 FIN；同包多个消息可共享序号。

### 11.2 Timestamp 和 latency 公式

| 消息 | 当前 Timestamp 来源 |
| --- | --- |
| HTTP request/response | message state 创建时，即消息首个被交给 parser 的 segment 的 capture time；检测缓存消息沿用 detection 起始时间。 |
| UDP DNS | 当前 datagram capture time。 |
| TCP DNS | 使当前 frame 完成并被处理的 segment capture time；不是专门保存的首 prefix 时间。 |
| 任意零值 | Ingester 回退当前触发 packet Timestamp。 |

配对 response 的 latency 为：

```text
if requestTimestamp 存在且 responseTimestamp 严格晚于 requestTimestamp:
    latency = responseTimestamp - requestTimestamp
else:
    latency = 0
```

Ingester 将 `time.Duration` 写入 ClickHouse UInt64 `latencyNs`；API 输出 `latencyNanos`。严格正才设置，零/倒退为 0。它是请求/响应 capture timestamp 差，不是 ClickHouse 写延迟、Server 处理时间或 WebSocket live latency。

## 12. 端到端示例

考虑同代 midstream TCP flow，canonical low endpoint 被默认视为 client：

1. packet 10 含 `POST /early` 的完整 request header、`Content-Length: 5` 和 body 前两字节；Decode 保留 TCP payload，重组确认 HTTP/1.1，header 注册 messageID=1，但 request 尚未完成。
2. packet 11 含 `100 Continue` 和 `201 Created Content-Length: 0` 两个 response；两者都完成，分配 messageID=2/3，都关联 request_message_id=1。201 使 outstanding request 出队。
3. packet 12 补余下三字节；request 完成但复用 messageID=1，packetSequences 为 `[10,12]`，full body 为五字节。201 response 的 Timestamp 是其首段 packet 11，latency 为 packet11 时间与 request 首段 packet10 时间之差（严格正时）。
4. 后续无配对 response 若到达，会获得新 messageID，但不会重新关联已经退役的 request。
5. Ingester 以**返回各消息时正在处理的 packet** 生成触发 Key：packet 11 是 `100` 和 `201` 两个 response 的 Key，packet 12 是完成的 request 的 Key；三者不是都由 packet 12 触发。三个消息分别按不同的完整 `(s,g,flowID,messageID)` 持久化。基础 packets/raw 与应用消息同批经 WriteBatch 成功后才确认。

DNS 例子：同 flow 两个 ID=0 的 query 依次来自方向 A，两个 response 从方向 B 到达；第一个 response 关联第一个 query，第二个关联第二个，latency 各自由 response/query capture time 计算。换 FlowID 的孤立 response 不共享 queue。

## 13. 测试、CI 与 NOT VERIFIED

### 13.1 Unit 场景索引

| 文件 | 代表性覆盖 |
| --- | --- |
| [`decode_test.go`](../../internal/protocol/decode_test.go) | Ethernet/SLL、IPv4/IPv6、UDP、ICMP/ICMPv6、全部 TCP flags、真实 offsets、短 header 不伪造、unsupported link、Summary 不含应用秘密。 |
| [`reassembly_test.go`](../../internal/protocol/reassembly_test.go) | 乱序、重传/重叠、输入复制、out-of-order FIN、per-flow/global cap、共享预算回收、lazy expiry、关联稳定性、并发 flows。 |
| [`bidirectional_test.go`](../../internal/protocol/bidirectional_test.go) | SYN/双向关联、midstream/custom method、FIN provenance、不完整 FIN、DNS FIFO/ID=0、关联上限、纯 ACK、未知协议和 disable 不影响 Decode。 |
| [`http1_test.go`](../../internal/protocol/http1_test.go) | target/header/body 脱敏输入、Content-Length、chunk extensions/trailers、pipeline、1xx、close-delimited FIN、截断拒绝。 |
| [`dns_test.go`](../../internal/protocol/dns_test.go) | UDP answers、TCP prefix、乱序重组、跨 flow 隔离、ID=0、malformed。 |
| [`correctness_audit_test.go`](../../internal/protocol/correctness_audit_test.go) | 关联耗尽不逐出猜测、early response、Upgrade/CONNECT、合法前缀遇 malformed suffix、真实字符串/provenance 记账、callbacks 清理。 |
| [`lifecycle_audit_test.go`](../../internal/protocol/lifecycle_audit_test.go) | disabled FIN/RST/expiry、DNS 大批量溢出、pending metadata 和相邻 range 合并。 |
| [`internal/ingest/ingester_test.go`](../../internal/ingest/ingester_test.go) | 生产 Decode→parse→清 transient→写库顺序、双向 HTTP 无 SYN、late SYN、UDP DNS 和共享预算。 |

GitHub Actions run `46926038596` 在 `3d9b72e` 的 unit/race/vet 及 integration job 全部成功。上述测试锁定具体算法，但不构成完整协议一致性或 fuzzing 证明。

### 13.2 证据限制

- Linux 5.8/5.15/6.1/6.6 × amd64/arm64 八行、Wireshark、真实 uninstall/CA rotation 均 NOT VERIFIED。
- Kind 的 HTTP/DNS/TCP/UDP 场景证明该环境端到端路径，不证明任意 TCP 堆栈、所有 malformed 输入或其他协议。
- parser allocation/copy/ticker 和 JSON round-trip 的优化需要 benchmark；当前没有把逻辑 reservation 当成完整 RSS 的验证结论。

## 14. 已知限制与后续修正

| 项 | 分类与当前影响 | 后续要求 |
| --- | --- | --- |
| layer offset 内容搜索 | 非 decoder 原生范围；重复/空/非常规 layer 可产生启发式位置。 | 增加封装矩阵和真实 raw 高亮回归，必要时保存 decoder 原始范围。 |
| FlowID 碰撞 | FNV-64a 后没有二次 endpoint 校验，同代碰撞会合并。 | 若需消除，flow state 应同时校验 canonical key，并更新存储/关联测试。 |
| lazy expiry | 无后台 sweeper；无调用时仅靠 Close。disabled UDP 与 TCP 的 touch 语义不同。 | 运维不得承诺到期点立即释放；若改 sweep，需测试共享预算和并发 Close。 |
| 逻辑预算 | 不覆盖全部 heap/RSS；legacy Accept 绕过 metadata charge。 | 新调用必须使用生产路径；优化前保持真实预算测试。 |
| 严格 framing | 当前接受若干混合 line ending/LF chunk 形式；strict-chunk policy 仍是已分诊维护项。 | 若收紧，明确兼容影响并增加正负测试，不能静默改变解析面。 |
| correlation 清理小项 | correlation-slot clearing、零计数 DNS STATUS/NXRRSET labels、normalized-sequence GoDoc 等仍属后续维护。 | 分别补实现/测试/文档，不把当前审查 READY 写成这些项目已完成。 |
| 协议范围 | Upgrade/CONNECT 后 opaque；不支持 HTTP/2、TLS 明文或任意 Wireshark 协议。 | 需要独立协议规格、预算和验证，不在当前 A 中隐式扩展。 |

## 15. 一手源码索引

- [`internal/protocol/decode.go`](../../internal/protocol/decode.go)：基础 Decode、错误、Summary 和 TCP transient 字段。
- [`internal/protocol/details.go`](../../internal/protocol/details.go)：frame/layer/network/transport JSON 与 offset 算法。
- [`internal/protocol/reassembly.go`](../../internal/protocol/reassembly.go)：方向、range、detection、expiry、关联、身份、时间。
- [`internal/protocol/budget.go`](../../internal/protocol/budget.go)：Server 共享并发安全 ledger。
- [`internal/protocol/http1.go`](../../internal/protocol/http1.go)：HTTP framing、full/redacted details、Upgrade/CONNECT 输入。
- [`internal/protocol/dns.go`](../../internal/protocol/dns.go)：DNS wire/details/RR/response code。
- [`internal/ingest/ingester.go`](../../internal/ingest/ingester.go)：canonical FlowID、SYN tracker、生产 parse 和 ProtocolMessage 转换。
