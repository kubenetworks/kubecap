---
title: PCAP 导出、快照与临时文件预算
date: 2026-12-03
status: 当前实现（as-built）
scope: export.pcap 安全门、单 StreamExport 快照、canonical join、spool、并发/字节预留、classic PCAP、错误/headers/audit 与浏览器失效
---

# 14. PCAP 导出、快照与临时文件预算

## 14.1 目的、范围与非目标

本卷描述 `GET /api/v1/export.pcap` 从授权 namespace 的 canonical metadata/raw 生成 classic PCAP 的当前实现。产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`，`3d9b72e` 仅调整测试等待条件。核心不变量是：**一个 Store 快照被完整迭代、校验并写入临时文件之前，不提交 200 或 PCAP 成功字节；缺 raw 的 metadata 必须保留到 coverage 计算，但不能伪造 packet record。**

通用路由和 packet/message DTO 见[第 13 卷](./13-http-api.md)；认证、viewpayload、Origin/CSRF 见[第 12 卷](./12-authentication-authorization.md)；raw 与 metadata 的独立 TTL 见[总规范](../technical-spec.md#414-clickhouse完整-schema迁移重试查询与-raw)。Server/Agent mTLS 与本卷的用户下载授权是不同边界，见[第 15 卷](./15-platform-tls.md)。

非目标包括 pcapng、metadata-only 降级导出、manifest/sidecar/JSON trailer、跨 Session 合并、导出任意 packet filter、跨进程分布式预算、TLS 明文恢复，以及声称已经由 Wireshark 验证。

## 14.2 调用方、被调用方与所有权

| Owner | 职责 | 源码 |
| --- | --- | --- |
| Browser/React | 生成显式范围，带 CSRF，读取 Blob/coverage headers，显示持久警告，使旧响应失效 | `web/src/api.ts`、`web/src/App.tsx` |
| `serverapi.Router` | session、Origin/CSRF、SAR、参数、reservation、spool、PCAP 校验、HTTP commit、audit | `internal/serverapi/export.go`、`router.go` |
| ClickHouse Store | 一个 SQL query/快照内 canonical selected packets + canonical raw LEFT JOIN，按固定顺序回调 | `internal/storage/clickhouse/query.go` |
| `pcapgo.Writer` | little-endian、microsecond classic PCAP header/records | 当前依赖 `github.com/google/gopacket/pcapgo` |
| Server 主进程/Chart | 解析导出限额，提供专用可写目录与 emptyDir 物理上限 | `cmd/kubecap-server/main.go`、`charts/kubecap/templates/server.yaml` |
| OS/文件系统 | 临时文件实际存储、write/stat/seek/close/remove 结果 | `os.CreateTemp` 及标准库 |

Router 的生产 `Store` interface 只包含 `StreamExport`，不包含独立 `ExportCoverage` preflight。Store 中保留的 `ExportCoverage` 方法不是当前 HTTP 流程的一部分。

## 14.3 请求参数与安全门

### 14.3.1 参数

仅支持 GET，公开 query 为：

| 参数 | 必需 | 解析与含义 |
| --- | --- | --- |
| `namespace` | 是 | 先用于 `pods/viewpayload` SAR，再进入 Store namespace 条件 |
| `session` | 是 | 非空字符串；进入 ClickHouse UUID 条件。HTTP 不提前做 UUID 格式校验 |
| `generation` | 否 | 十进制 uint64；0 在解析层合法；用于限定一代 |
| `from` | 是 | Unix 秒整数或 RFC3339Nano，转 UTC |
| `to` | 是 | 同上；必须严格大于 from |

没有时间默认值、limit 或 cursor。其他 query 参数不会进入 `PacketFilter`；当前 HTTP 对额外 `limit/cursor/q/ip/...` 是忽略而不是统一 400。直接调用 Store 的 raw range 校验则明确拒绝非 nil cursor 和非零 limit。

namespace 为空由公共授权门返回 400 `namespace is required`。session 为空为 400 `session is required`；from/to 缺任一为 400 `from and to are required`；非法 generation/time 或 `from>=to` 为 400。session 非空但不是合法 UUID 时，真实 Store 查询错误最终通常为 503 `export snapshot failed`，不是专门的 400 UUID 错误。

### 14.3.2 实际安全顺序

外层 `authenticate` 已先验证 `kubecap_session`，随后 handler 执行：

```text
requireExport:
  有 Origin -> allowed Origin + CSRF
  无 Origin -> Sec-Fetch-Site:same-origin + 合法 allowed Referer origin + CSRF
authorize(namespace, viewpayload)
storeAvailable
解析 session/generation/from/to
获取进程级 export reservation
创建临时文件并迭代快照
```

PCAP 只查 viewpayload，不额外查 viewtraffic，也不做无权限的 metadata-only 输出。与 live 不同，export 不先 List CaptureSession 做 membership 检查；它依靠 namespace SAR 和 Store 的 namespace/session/generation/range 条件选择已持久化数据。SAR/CSRF 先于容量获取，未授权请求不能通过占满导出槽形成直接资源耗尽路径。一般认证、授权和 Store 未配置的状态分别为 401/403/503，详见[第 12 卷](./12-authentication-authorization.md#1263-为什么-export-get-是例外)。

无 Origin 的 fallback 不接受“仅凭 Cookie”：Referer 必须可解析、有 scheme/host、无 userinfo，`Sec-Fetch-Site` 必须精确为 `same-origin`，Referer 的 `scheme://host` 必须 allowed。跨站 Origin 存在时走普通 Origin 路径，不能借合法 Referer 绕过。所有路径仍需 CSRF cookie + header + 当前 session 服务端记录。

## 14.4 单 StreamExport 快照与 canonical 选择

### 14.4.1 输入校验

`Store.StreamExport(ctx, filter, emit)` 先执行 `validateRawFilter`：namespace/session 非空、from/to 非零、from<to、cursor 为 nil、limit 为 0。HTTP 构造的 filter 只含 namespace、session、可选 generation、from、to。

### 14.4.2 一个 SQL 中的两个 CTE

当前查询结构是：

```sql
WITH selected_packets AS (canonicalPacketRows(filter)),
     canonical_payloads AS (canonicalPayloadRows(filter))
SELECT packet.eventTime, packet.sessionID, packet.generation, packet.sequence,
       packet.linkType, packet.originalLength, packet.capturedLength,
       raw.eventTime, raw.linkType, raw.rawPacket
FROM selected_packets AS packet
LEFT JOIN canonical_payloads AS raw
  ON (raw.sessionID,raw.generation,raw.sequence)
   = (packet.sessionID,packet.generation,packet.sequence)
ORDER BY packet.generation,packet.sequence,packet.eventTime,packet.sessionID
SETTINGS join_use_nulls = 1
```

这是一段说明实际查询结构的伪代码式摘录，不是另一个可编译实现。代码以同一个 ClickHouse query/数据库快照作为一致性边界；没有先做一次 coverage query、再用另一个可能变化的 raw query。

- `selected_packets` 先应用 namespace/session/generation/时间和所有已设 PacketFilter，再按 `(sessionID,generation,sequence)` 分区，以全部 packet 非 key 列确定性 DESC 选 rank=1。
- `canonical_payloads` 只按可选 session/generation 预过滤，再按包键以 `eventTime DESC,linkType DESC,rawPacket DESC` 选 rank=1；raw CTE 自身不按 from/to 限制。
- 因而 canonical raw 版本可以来自时间窗外的同 key 重试行，但可见性由时间窗内 selected packet 控制。这是重试去重语义，不是改写 packet 事件时间。
- LEFT JOIN + nullable scan 使每个 selected metadata row 都 emit；只有 raw timestamp/link/payload 三者均非 nil 才构造 `Raw`。缺 raw 时 `Raw=nil`，metadata 不消失。
- 构造的 `Raw.Key` 强制采用 packet key，`Raw.OriginalLength` 采用 packet originalLength，timestamp/linkType/raw bytes 来自 raw。HTTP 仍重新检查 key/link，不能把 Store 赋值当成省略校验的理由。

scan、rows iteration 或 emit callback 错误都会停止并返回。query 返回顺序是 `(packet.generation,packet.sequence,packet.eventTime,packet.sessionID)` ASC。

### 14.4.3 与旧 preflight 的区别

保留的 `ExportCoverage` 独立方法可计算 Total/Missing/Truncated/MinTime/MaxTime/raw LinkTypes，但生产 Router 不调用它。当前 coverage 在 StreamExport 的同一迭代中重新计算。特别是生产还会检查**缺 raw 行的 metadata link type**，不能只靠独立方法的 raw link type 集合替代。

## 14.5 Spool 生命周期与提交点

生产流程为：

```text
acquire concurrency slot
spool = os.CreateTemp(EXPORT_TEMP_DIR,"kubecap-export-*.pcap")
defer close(spool) + remove(spool.Name) + reservation.release()

writeExportSnapshot:
  为每个 metadata row 计算 Total/Truncated
  首条 metadata 时预留并写 24-byte global header
  缺 raw -> Missing++，不写 record
  有 raw -> 校验 key/link/order，预留 16+len(raw)，写 record
完成全部迭代后检查 Total/Missing/link 终态
Seek(0)
Stat() 得最终文件大小
设置 PCAP headers 和 Content-Length
WriteHeader(200)
io.Copy(response,spool)
复制成功后写 export audit
```

临时文件为空目录时使用 OS 默认 temp；Chart 设置为 `/var/tmp/kubecap/exports`。成功前只写临时文件，不在 RAM 构造完整 PCAP，也不向客户端发送前缀。snapshot 中途失败会返回 JSON 错误，不会把已写前缀当成功下载。

Seek 失败为 500 `could not replay export`，Stat 失败为 500 `could not finalize export`。`io.Copy` 失败时 `panic(http.ErrAbortHandler)` 中止连接；Content-Length 使客户端可识别截断。此路径不写成功 export audit，但 defer 仍执行清理。

## 14.6 并发、单文件与 aggregate reservation

### 14.6.1 配置

| 配置 | 默认 | 校验/Chart value |
| --- | --- | --- |
| `EXPORT_CONCURRENCY` | 2 | 正整数；`server.exports.concurrency` |
| `EXPORT_SPOOL_LIMIT` | `1Gi` = 1,073,741,824 bytes | Kubernetes quantity，必须为正整字节；`server.exports.spoolLimit` |
| `EXPORT_TOTAL_SPOOL_LIMIT` | `2Gi` = 2,147,483,648 bytes | 正整字节且 >= per-file；`server.exports.totalSpoolLimit` |
| `EXPORT_TEMP_DIR` | 空（OS temp） | trim 空白；Chart 为专用 `/var/tmp/kubecap/exports` |

直接构造 Router 时非正并发/字节值回默认值；生产环境入口则拒绝非正配置。总量小于单文件量时启动失败。

### 14.6.2 锁与精确记账

`exportBudget` 有一个 mutex，保护 `active` 和全进程 `reserved`。每个请求获得一个带 `sync.Once` 的 `exportReservation`。

```text
acquire:
  lock
  若 active >= maxConcurrent -> errExportBusy，不增加 active
  否则 active++
  返回 reservation

reserve(amount):
  amount < 0 -> 普通错误
  lock
  totalLimit = 配置值或默认 2Gi
  若 amount > totalLimit-reserved -> errExportCapacity，不增加任何计数
  否则 reserved += amount；本请求 reservation.reserved += amount

release（once）:
  lock
  budget.reserved -= reservation.reserved
  active--
```

记账公式为：

```text
首条 metadata 触发：24 bytes global header
每条实际 raw record：16 bytes record header + len(raw.Data)
单文件逻辑值 spooled = 24 + Σ(16+Ni)
全进程逻辑值 = 所有 active export 的已预留字节之和
```

缺 raw metadata 只计 Total/Missing，不预留 record 字节。预留发生在对应 WriteFileHeader/WritePacket 之前；写失败后本次已预留量仍由 defer 一次性归还。并发满立即 429 `another export is already using the available concurrency; retry shortly`，aggregate 满为 429 `aggregate temporary export capacity is exhausted; retry shortly`，两者均 `Retry-After: 1`。不排队等待槽位。

单文件在写 header/record 前检查 `spooled+bytes > limit`；超过为 413 `PCAP export exceeds the configured <N>-byte spool limit`。恰好等于限制允许。逻辑记账不含目录项、文件元数据、块对齐和其他文件系统开销。

Chart 将专用 `emptyDir.sizeLimit` 设为同一 totalSpoolLimit，提供物理容量约束；逻辑 reservation 与 kubelet 的实际计量时点不同，不能当作完全一致的字节级证明。Server 单副本意味着当前预算是进程级全局；没有跨 Server 实现。

## 14.7 逐行 key、顺序、link 与 coverage 校验

### 14.7.1 顺序与身份

维护前一 packet key：

- generation 必须非递减；
- 同 generation 的 sequence 必须严格递增；
- 违反任一返回 500 `raw packet stream is not ordered`。

当前 filter 固定一个 Session，因此没有额外比较 sessionID 的变化，也不以 timestamp 作为主排序检查。跨 generation 时 sequence 不要求从特定值开始，只受 Store 排序和上述规则约束。

首条 **metadata** 即使 Raw=nil 也确定 `coverage.LinkTypes[0]` 并写 global header。之后每条 metadata linkType 必须相同；每个存在的 raw 还必须满足：

```text
raw.Key == packet.Key
raw.LinkType == packet.LinkType
```

key 不同为 500 `export metadata and raw packet identity differ`；metadata 或 raw link 不一致均为 409 `mixed link types require a narrower range or one generation`。调用方应缩小范围或指定 generation，而不是让 writer 猜测转换。

### 14.7.2 Missing 与 Truncated

每个 metadata row 先 `Total++`。两条独立规则为：

```text
若 packet.CapturedLength < packet.OriginalLength：Truncated=true
若 Raw=nil：Missing++，跳过 record，继续后续 metadata
```

有 raw 时：

```text
CaptureLength = len(raw.Data)
OriginalLength = max(len(raw.Data), raw.OriginalLength, packet.OriginalLength)
若 OriginalLength > len(raw.Data)：Truncated=true
Timestamp = raw.Timestamp
```

该 max 同时保证 pcapgo 的 `CaptureLength<=Length` 前置条件。metadata capturedLength 与 raw 实际长度若不一致，没有单独的 mismatch 错误；截断标志使用上述 OR 逻辑。

部分缺失允许成功：missing rows 不在 PCAP 文件中，但数量进入 response header。终态检查为：

| 条件 | 结果 |
| --- | --- |
| `Total==0` | 404 `no packets match this export range` |
| `Missing>Total` | 500 `invalid export coverage` |
| `Missing==Total`（此时 Total>0） | 409 `no raw packets are available in this range` |
| writer 仍 nil | 500 `export coverage has no link type` |
| 其他 | 允许 replay/200 |

即使最终因全缺 raw 返回 409，临时文件也可能已写 global header；它会被删除，不向客户端提交。

## 14.8 Classic PCAP 字节布局

当前使用 `pcapgo.NewWriter`，不是 `NewWriterNanos`，因此是 little-endian、版本 2.4、microsecond 精度。global header 固定 24 字节：

| 偏移 | 长度 | 小端字段/当前值 |
| ---: | ---: | --- |
| 0 | 4 | magic 数值 `0xa1b2c3d4`；文件首四字节为 `d4 c3 b2 a1` |
| 4 | 2 | version major = 2 |
| 6 | 2 | version minor = 4 |
| 8 | 4 | thiszone = 0 |
| 12 | 4 | sigfigs = 0 |
| 16 | 4 | snaplen = 1 MiB = 1,048,576 |
| 20 | 4 | network/link type = 第一条 metadata 的 linkType |

每条实际 raw record 为 16-byte header 加原始 bytes：

| 相对偏移 | 长度 | 值 |
| ---: | ---: | --- |
| 0 | 4 | `uint32(raw.Timestamp.Unix())`，little-endian |
| 4 | 4 | `raw.Timestamp.Nanosecond()/1000`，即 microsecond，亚微秒被截断 |
| 8 | 4 | incl/captured length = `len(raw.Data)` |
| 12 | 4 | original length = 上述三者 max |
| 16 | N | 未经额外修改的 raw bytes |

pcapgo 对 zero timestamp 会替换为当前时间；生产 raw 来自数据库 timestamp，正常路径不是 zero。文件体只有 global header 和 records，**没有 manifest、sidecar、JSON trailer 或文本 summary**。

file header snaplen 是固定声明，不是本层再次截断器。当前代码不会把 >1 MiB 的已存 raw 截到 1 MiB，也没有显式拒绝 `len(raw.Data)>snaplen`；在完整包/较大 snapLen 的 libpcap 数据中，record incl_len 可能超过该声明。这是当前格式边界，后续若要求严格一致，必须选择动态 snaplen、拒绝或显式截断并补测试，不能声称现状会自动处理。

## 14.9 HTTP 成功响应、错误与审计

### 14.9.1 成功 headers

完整 spool 成功后返回 200，并保留通用 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`：

```http
Content-Type: application/vnd.tcpdump.pcap
Content-Disposition: attachment; filename="kubecap-3d6f2b70-2c64-4c82-9f2e-e6e236a9db51.pcap"
Kubecap-Missing-Packets: 1
Kubecap-Truncated: true
Content-Length: 64
```

上例 64 bytes 对应 global header 24 bytes 加两条各含 4-byte raw 的 records（每条 16+4 bytes）；实际值始终来自 Stat 的完整文件大小。

文件名通过 `safeFilename(session)`：只保留 ASCII 字母、数字、`-`、`_`，其他 rune 换成 `_`，再用 `strconv.Quote` 放入 `filename=`。空结果回退 UTC `20060102T150405Z`；不过 HTTP 已拒绝空 session。文件名不是额外授权或完整性凭证。

### 14.9.2 错误映射

| 状态 | 触发与消息/headers |
| --- | --- |
| 400 | 参数缺失/非法、from>=to；常规 JSON error |
| 401 | 无/无效 session |
| 403 | Origin/Referer/fetch metadata/CSRF 或 viewpayload 拒绝 |
| 404 | `no packets match this export range` |
| 409 | 全缺 raw；metadata/raw mixed link types |
| 413 | 单文件逻辑 spool 超限，消息含实际 byte limit |
| 429 | 并发或 aggregate 饱和；`Retry-After: 1` |
| 500 | CreateTemp、Seek、Stat、raw key/order/coverage/link 内部不一致；分别使用通用或固定消息 |
| 503 | 非 `exportError` 的 query/scan/iterate/encode 等 snapshot 失败，统一 `export snapshot failed` |

普通 snapshot 错误不回显 SQL 或存储内部错误。错误发生在 commit 前时是 JSON，不是带 PCAP Content-Type 的部分文件。commit 后复制失败不再能改成 JSON 状态，而是 abort。

### 14.9.3 Audit

仅 `io.Copy` 完整成功后写 stderr slog JSON audit，`msg="kubecap audit"`、`event="export"`，字段为：

```json
{"event":"export","identity":"alice","namespace":"shop","session":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","missing_packets":1,"truncated":true}
```

实际日志另有 time/level/msg。失败 snapshot、拒绝、spool 错误和复制失败不写成功 export audit。日志不含 token、Cookie、请求 headers、raw bytes 或后端错误。

## 14.10 浏览器 warnings、下载与异步失效

`web/src/api.ts` 使用 same-origin credentials、`referrerPolicy: same-origin`、CSRF header，并把成功响应读为 Blob。coverage 解析为：

```text
missingText = header Kubecap-Missing-Packets，缺省 "0"
missing = Number(missingText) 是非负 safe integer 时采用，否则 0
truncated = (Kubecap-Truncated == "true")，其他值均 false
```

因此 malformed coverage headers 在前端被保守归到无数量/非截断显示，不是独立文件完整性验证。非 2xx 抛 `ApiError`；当前 export helper 使用通用 `export failed with status N`，不像普通 JSON client 读取服务端 error.message。

`App.downloadPCAP` 要求 auth 和已选 Session；未编辑时间时每次以 `now-15m..now`，编辑后使用自定义范围；只传 namespace/session/当前 applied generation/from/to。成功后创建 Object URL、点击 `kubecap-<session>.pcap`，并在 `setTimeout(...,0)` revoke。

- `missing>0` 和 `truncated=true` 分别形成持久警告，说明下载只含可用且获授权 raw。
- 无 warning 时的文案也只承诺授权 raw，不承诺全网络无损。
- 403 显示需要 viewpayload；其他错误显示失败。
- `exportRequest` 递增 ticket 与 `authGeneration` 共同检查 success/error/finally。login/logout、实际 namespace 变化和显式 Session 改变都会使旧响应失效，旧 Blob 不会在新上下文下载或覆盖状态。

前端 Session 切换会触发 export invalidation，但当前 packet detail 的 Session 切换另有未完全失效的已知缺口，见[第 13 卷](./13-http-api.md#1313-并发客户端行为与资源限制)。

## 14.11 清理、取消与运维后续

### 14.11.1 当前清理保证

所有已获取 reservation 后的正常/错误 return 都通过 defer close、remove 和 once release；CreateTemp 失败则显式 release。请求 context 传入 Store，因此客户端取消可中止数据库迭代；已经在写/复制的 OS 操作依赖各自返回。临时文件在响应复制期间仍须存在，完成前不能提前删。

当前没有 per-export 独立写进度 deadline；生产应用 HTTP server 也没有整体 WriteTimeout。`io.Copy` 出错会 abort，但完全 stalled 的客户端可能长期占用 active slot 和已预留字节，这是明确的后续运维硬化项。

### 14.11.2 后续修正/运维项

1. **orphan spool**：进程/container 硬重启不会执行 defer；当前没有启动时扫描同 Pod 遗留 `kubecap-export-*.pcap` 的回收机制。后续需实现同 Pod orphan reclaim，并避免误删其他活跃文件。
2. **unlink/物理占用可见性**：close/remove 错误当前被忽略，没有 orphan bytes metric 或告警；逻辑 reservation 归零不等于内核已回收所有磁盘块。后续需报告失败并监控专用卷。
3. **stalled client**：需增加 per-export write/progress deadline，并验证 deadline 与 `http.ErrAbortHandler`、audit 和 reservation 清理的组合。
4. **文件系统余量**：逻辑 aggregate 不含全部物理开销；部署者应评估 ephemeral-storage requests、emptyDir 容量和文件系统 headroom。
5. **固定 file snaplen**：需明确 >1 MiB raw record 的兼容策略，不能依赖 writer 自动截断。
6. **raw 保留**：raw 默认 24h、metadata 默认 168h；`storeRaw=false` 不 retroactively 补 raw。409/部分 Missing 可能是预期保留策略结果，不一定是数据库故障。

这些后续项不改变当前“失败 snapshot 不提交假成功”和专用 emptyDir 物理上限的现有控制。

## 14.12 端到端示例

```text
Browser                                            Server                         ClickHouse
  | GET /api/v1/export.pcap?namespace=shop            |                               |
  |   &session=3d6f2b70-2c64-4c82-9f2e-e6e236a9db51 |                               |
  |   &generation=2                                   |                               |
  |   &from=2026-12-03T00:00:00Z                      |                               |
  |   &to=2026-12-03T00:15:00Z                        |                               |
  | Cookie: kubecap_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA |
  | Cookie: kubecap_csrf=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB   |
  | X-CSRF-Token: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB     |
  | Referer: https://kubecap.test/analyzer            |                               |
  | Sec-Fetch-Site: same-origin                       |                               |
  |                                                   | session + metadata + CSRF      |
  |                                                   | SAR core pods/viewpayload      |
  |                                                   | acquire slot + CreateTemp      |
  |                                                   | StreamExport(one query)        |
  |                                                   |------------------------------>|
  |                                                   | metadata + optional raw rows   |
  |                                                   |<------------------------------|
  |                                                   | validate + complete spool      |
  | 200 + Content-Length + Missing/Truncated headers  | Seek/Stat                      |
  | classic PCAP bytes                                | io.Copy                        |
  | Blob 下载，显示 missing/truncated warning          | 完整复制后 export audit        |
```

若 metadata 有 3 行、其中 1 行无 raw，输出含 2 个 records 和 `Kubecap-Missing-Packets: 1`；若 3 行都无 raw，则是 409 JSON 而不是只有 global header 的 200 PCAP。若同范围出现 Ethernet=1 与 Linux SLL=113，则 409，指定单一 generation 后可重试。

## 14.13 测试与证据边界

| 类别 | 文件/代表场景 | 当前证据 |
| --- | --- | --- |
| Unit/API | `internal/serverapi/export_test.go`：首行/中途 snapshot 失败不 commit、缺 raw 行 mixed metadata link、late raw link、Origin/CSRF/fetch metadata、generation、headers、PCAP round-trip | 当前 CI unit/race 覆盖 |
| Unit/resource | 同文件：并发/aggregate fail-fast、安全先于容量、精确 44-byte 小文件记账、per-file/iteration/CreateTemp 后目录与 reservation 清理 | fake Store + 真实 temp dir |
| Store integration | `internal/storage/clickhouse/integration_test.go` 的 `TestExportCoverageAndRawStream`：单查询 optional raw、UTC、wrong namespace、missing/orphan、callback error | CI 真 ClickHouse 25.8 |
| Browser | `web/src/api.test.ts` 与 `App.test.tsx`：Blob、headers、missing/truncated 持久 warning、auth/namespace/Session 失效 | 当前 CI Web job |
| Playwright | `web/e2e/analyzer.spec.ts`：production Router 下载、文件名、microsecond magic | K8s/Store/Hub 是 fake，不是真实数据面 |
| Kind | `tests/e2e/rollout_test.go`：storeRaw=false 409、跨 link type 409、单代 200、`TestPCAPExportOpensWithTcpdump` | 当前指定 Kind 环境，tcpdump 实读 |
| CI | GitHub Actions run `46926038596` 在 `3d9b72e` 四 job SUCCESS | 不运行 opt-in performance/overload |

**Wireshark GUI/CLI 仍为 NOT VERIFIED**；只有 tcpdump 实际读取证据。可选 `web/src/api.test.mjs` 仍因对 `PCAPExport` object 而非 `.blob` 调 `arrayBuffer()` 为 RED，且不在 Vitest/CI；这是 fixture 修正项，不是产品 export 回归证据。真实 orphan 重启回收、stalled client、其他文件系统和未执行平台组合同样不得推断通过。

主要源码：`internal/serverapi/export.go`、`internal/storage/clickhouse/query.go`、`cmd/kubecap-server/main.go`、`charts/kubecap/templates/server.yaml`、`web/src/api.ts`、`web/src/App.tsx`。
