---
title: Web 分析器当前实现
date: 2026-12-03
status: 当前实现（as-built）
scope: React 单页分析器、REST/live 客户端、浏览器恢复与 PCAP 交互
source_baseline: f8d7130aa06992aaac88fc354b26e165d039bf8f
---

# 16. Web 分析器

## 16.1 目的、范围与边界

本分册描述 `web/src`、嵌入资源和浏览器测试的真实行为。它解决已授权用户登录、创建策略、观察 Session、合并历史与实时包、检查详情以及下载 PCAP 的问题；不实现采集、ClickHouse 查询、TokenReview 或 SAR，这些分别属于[总规范](../technical-spec.md)与[运维分册](18-observability-and-runbook.md)。

非目标包括：Wireshark 显示过滤器、完整策略编辑器、普通历史翻页、跨标签页同步、浏览器端 bearer token 持久化、Server 多副本状态共享，以及 B/C/D TLS 解密范围。页面只能降低误操作和异步竞争风险，不能替代 Server 的认证、授权和脱敏。

| 边界 | 调用方 | 被调用方/依赖 |
| --- | --- | --- |
| SPA 入口 | 浏览器、Playwright | React 19、`main.tsx`、`App` |
| 数据访问 | `App`、表单组件 | 同源 REST、`fetch`、cookie session、CSRF |
| 实时数据 | 选中一个 Session 的 `App` | 同源 `ws/wss` WebSocket |
| 展示 | `App` | TanStack Virtual、递归协议树、hex/ASCII |
| 生产交付 | Go Server 静态路由 | `web/embed.go` 的 `web/dist` |
| 可测试性 | Vitest/Playwright/preview | 可注入 `AnalyzerClient` 和确定性事件 |

## 16.2 入口、组件与完整视图

`web/src/main.tsx` 把默认 `App` 挂到 root；`web/embed.go` 用 `//go:embed all:dist` 嵌入构建产物。`App` 接受 `initialEvents`、`initialNamespace`、`initialSession` 和可选 `client`。存在 `initialEvents` 即 preview；preview 使用伪身份 `Preview`，没有注入 client 时不访问资源或 live，但主动 Apply filters 可调用 preview 的 snapshot 路径。

| 组件/区域 | 当前职责与交互 |
| --- | --- |
| `LoginForm` | 受控 password token；trim 后非空才能提交；pending 防重复；`await onLogin` 结束后无论成败清空本地 token。 |
| App header | 显示 `auth.identity`，提供 Sign out。 |
| `PolicyForm` | 创建 Deployment/StatefulSet 策略；workload datalist 可手输；显示创建成功/失败。 |
| Policy 数量提示 | 仅显示当前 namespace 的 policy 数；没有详情、编辑、更新或删除控件。 |
| PCAP export 侧栏 | 编辑 from/to、选择当前 Session 后导出、显示持久成功/警告/错误。 |
| Filter panel | namespace、Session、Apply filters、live/pause、Session 健康和结构化过滤。 |
| `PacketTable` | Time/Seq/Source/Destination/Protocol/Length/Summary；虚拟化、选择、键盘操作、自动跟随。 |
| Protocol messages | HTTP/DNS 摘要、flow/message/request 关联、latency、packetSequences 和递归 details。 |
| Packet details | 选中包、summary、`ProtocolTree`、字段 byte range、raw hex+ASCII 和权限提示。 |
| Gap/error/status | recovery banner 与 Retry、snapshot 错误、资源/messages 错误、live 状态。 |

Session 下拉含 `All sessions (live off)`；若当前选中项已不在列表，仍保留一个未知 Session option。刷新只在当前 Session 为空时自动选择第一个有 `status.sessionID` 的项，不会无故覆盖用户选择。

## 16.3 状态所有权与数据字段

`App` 是跨组件状态的唯一 owner；子组件只拥有局部展开、输入和提交状态。主要 React state/ref 如下，不能用服务端字段反推不存在的客户端保证。

| 状态组 | 实际状态 |
| --- | --- |
| 认证 | `auth`、`loginPending`、`loginError`、`authGeneration` ref；`AuthSession={identity,groups,expires,csrfToken}`。 |
| namespace/资源 | 草稿 `namespace`、已应用 `activeNamespace`、`namespaceGeneration`、`sessions/workloads/policies/messages/messageError`、`resourceRequest`。 |
| 查询 | `draft`、`appliedFilters`、`filtersRef`、`queryPending/queryError`、`queryGeneration`、`activeQuery`、`snapshotPending`。 |
| 包 | `packets`、保存同一 canonical Map 的 `packetsRef`；完整键为 `sessionID:generation:sequence`。 |
| 详情 | `selected`、`detailRequest/detailPending/detailError`、`selectedField{path,range}`。 |
| 暂停 | `paused`、`pausedView`；derived `pausedCount` 是 canonical 中不在 pausedView 的 key 数。 |
| live/recovery | `liveStatus`、`recovering`、`outstandingGap`、`queuedGaps`、`recoveryPackets`、`initialRecoveryStarted`、`gapMessage/lastGap`。 |
| 导出 | `exportPending/exportRequest/exportMessage/exportFrom/exportTo/exportCustomRange`。 |

Packet DTO 包含 `id,sessionID,generation,sequence,namespace,workloadKind?,workloadName?,podName?,timestamp,source,destination,protocol,length,capturedLength?,originalLength?,direction?,layers?,summary,parseError?,details,rawBase64?`。Message DTO 包含 `sessionID,generation,sequence,flowID,messageSequence,timestamp,protocol,direction,requestMessageSequence?,method?,target?,httpStatus?,dnsQuery?,dnsType?,dnsResponseCode?,latencyNanos?,details,packetSequences?`。Session 展示使用 phase、generation、captureMode、received/written/dropped、fallbackReason、transportLossUnknown 和 Ready condition。

## 16.4 REST 与 live 客户端合同

`requestJSON` 对所有 JSON 请求设置 `credentials:'same-origin'` 和 `Accept: application/json`；有 body 时设置 JSON Content-Type。非 2xx 转 `ApiError{status,message}`，优先采用 `error.message`，无法解析则使用通用状态文案；204 返回 `undefined`，其余成功响应按 JSON 解析。

| 方法 | 路径与输入 | 输出/特殊行为 |
| --- | --- | --- |
| `login` | POST `/api/v1/auth/token`，`{token}` | `AuthSession`；客户端不手工添加 Origin，由浏览器产生。 |
| `logout` | POST `/api/v1/logout`，CSRF header | 无 body。 |
| `listPackets` | GET `/api/v1/packets` | `PacketPage{packets,nextCursor?}`；序列化所有已定义 filter。 |
| `getPacket` | GET `/api/v1/packets/{encodeURIComponent(id)}?namespace=...` | 单个 Packet，可含 rawBase64。 |
| `listMessages` | GET `/api/v1/protocol-messages` | 解包 `messages` 数组。 |
| `listSessions` | GET `/api/v1/sessions?namespace=...` | 解包 `sessions`。 |
| `listWorkloads` | GET `/api/v1/workloads?namespace=...` | 解包 `workloads`。 |
| `listPolicies` | GET `/api/v1/policies?namespace=...` | 解包 `policies`。 |
| `createPolicy` | POST `/api/v1/policies?namespace=...`，CSRF + typed JSON | 返回 PolicyResource；没有 update/delete 方法。 |
| `exportPCAP` | GET `/api/v1/export.pcap` | 返回 `{blob,missing,truncated}`，不是 Blob 本身。 |

Packet query 支持 `namespace,session,generation,workloadKind,workloadName,pod,protocol,q,ip,srcIP,dstIP,port,srcPort,dstPort,from,to,cursor,limit`。Message query 支持 `namespace,session,generation,flowID,protocol,from,to,limit`；UI 实际只传其中的一个子集，见 16.7。

PCAP 请求带 same-origin credentials、`referrerPolicy:'same-origin'` 和 CSRF，不手工设置 Origin。非 2xx 只给 `export failed with status N`。`Kubecap-Missing-Packets` 仅在非负 safe integer 时接受，否则按 0；只有 `Kubecap-Truncated` 精确等于 `true` 才置位。响应体读成 Blob。

`connectLive` 从当前页面构造绝对同源 `/api/v1/live`，HTTPS 转 wss，其余转 ws，并传 namespace/session。wire 支持 `packet`、`batch{packets[]}` 和 `gap`；batch 按数组顺序展开，gap 不展开也不隐藏。Server 的 live chunk/batch 最多 64 packets，不得与 Agent gRPC 的 256 packets/10ms、约 3MiB 限制混淆。未知事件类型被静默忽略；非法 JSON 或处理异常把状态置为 `error`。

## 16.5 登录、namespace、过滤与策略提交

### 登录和登出状态机

```text
未认证 --登录成功--> 使所有旧授权异步状态失效 -> 清 Session -> 写入新 auth
未认证 --登录失败--> 保留登录页与 loginError；token 输入由 LoginForm 清空
已认证 --logout----> 先本地失效并清 auth/Session，再 best-effort 请求 Server
已认证 --8h/重启--> Server 拒绝；前端 expires 本身不启动倒计时
```

登录 owner 是 App，Server session owner 是 Server。App 不把 bearer 写 localStorage，也不把 401 全局转换成登出。logout 即使请求失败也保持本地登出，并在登录页显示失败。

### Apply filters

namespace 草稿与 activeNamespace 分离；只有 Apply filters 才把 trim 后 namespace 和 draft 转为已应用条件。namespace 实际改变时推进 `namespaceGeneration`，清 Session、Sessions、workloads、policies、messages、导出状态，并递增 resource/export tickets。away/back 也各推进一次，旧 continuation 不能借相同字符串复活。Apply 还使 detail 失效并清 selected/field；query identity 的变化再清 canonical packets、暂停和恢复状态。

过滤字段包括 generation、workload kind/name、pod、protocol、summary contains、either/source/destination IP、either/source/destination port、from/to。datetime-local 转 ISO；live 本地匹配的 from 为包含下界、to 为排他上界。endpoint 解析支持带方括号 IPv6 和单冒号 host:port；复杂非法输入的最终权威校验仍在 Server。

### PolicyForm 输入与输出

名称使用 required 和 `[a-z0-9.-]+` pattern；workload name/interface 必填。protocol/CIDR 列表按空白或逗号拆分，端口支持单值和 `first-last`，要求整数、1..65535、first≤last；非法端口在发请求前报错。两个 rate 为空或数值≤0 时省略属性，使用有限 Server 默认 1000 packets/s 和 1048576 bytes/s；零不表示 unlimited。

请求始终发送 captureMode、interface、`filter.protocols`、空 `bpfFilter:''`、snapLen 和 storeRaw；非空 CIDR/端口数组才发送。当前 UI 没有 raw BPF 编辑框，因此不能直接通过此表单配置 raw BPF。

提交前 App 捕获 `{authGeneration,activeNamespace,namespaceGeneration}`；create 成功后再次核对，再带同一 epoch 刷新资源。PolicyForm 另以字符串 epoch 防护 success/error/finally，epoch 变化清旧消息并恢复提交能力。两层防护避免旧 namespace/身份创建完成后启动旧刷新或覆盖新表单。

## 16.6 资源轮询与请求仲裁

登录后立即并行刷新 Sessions、workloads、policies 和当前 Session 的 messages，并每 2000ms 重试一次。activeNamespace、appliedFilters、auth、Session 或 client 变化会重建 effect、立即刷新并重设 timer；cleanup 清 timer、使 active=false，并递增 resourceRequest。

资源刷新使用递增 ticket 的 latest-request-wins，并在成功和错误路径检查 authGeneration、namespaceGeneration 和 ticket。policy/workload 的 403 被视为可选空面板，不阻断有权限的 Sessions/messages；Sessions 或其他错误进入 messageError。message 请求固定 limit=200，只传 session、generation、protocol、from、to，不继承 workload/pod/IP/port/q。

普通 packet snapshot 不随该 2 秒 timer 轮询；只有 auth、activeNamespace、appliedFilters 或 Session 改变时请求一次。这样 Session counters 会更新，但历史包列表不会因 resource polling 自动重新查询。

## 16.7 Packet snapshot、过滤、Map 顺序与单页限制

普通 snapshot 固定 `limit=200`，API 虽返回 nextCursor，页面没有上一页/下一页，也不自动耗尽普通游标。query identity 排除 cursor/limit，并排除 undefined/空字符串；identity 改变才清包、暂停、恢复和 gap。pending snapshot 以 authGeneration、queryGeneration 和独立 pending 计数控制结果及 Loading 状态。

历史、live 和 recovery 都进入同一个 canonical Map：

```text
key(p) = (p.sessionID, p.generation, p.sequence)
merge(current,incoming):
  依次 upsert current 和 incoming，同 key 后者替换前者
  按 timestamp 字符串升序，再 generation 数值升序，再 sequence 数值升序
  仅保留排序后的最后 5000 行，并从这 5000 行重建 Map
```

旧 snapshot 只 upsert，绝不清除请求期间已到的 live/recovered 行。5000 是显示、canonical Map、recovery collected 和恢复期 live buffer 各自的行上限，不是数据库总量或抓取上限。timestamp 使用字符串字典序，依赖 Server RFC3339 形式；排序没有额外 sessionID tie-break，因为同 key 已去重，完整跨 Session 排序以时间、代、序号为实际规则。

`PacketTable` 的估算行高 38、overscan 12、initialRect 1000×480；非暂停时随最新行滚底。click、Enter、Space 均可选包，空结果显示明确 empty state。

## 16.8 Live batch、暂停、重连与 gap recovery

### Live 和暂停

未选 Session、无 auth，或无 client 的 preview 不建 WebSocket，状态为 idle。App 丢弃非当前 Session 或不满足当前 filters 的 live packet。收到 gap 交给 recovery；正常 packet 在 recovery 期间进入有界 live buffer，否则直接 upsert。

Pause 只复制当前 canonical rows 到 pausedView 并冻结显示；采集、ClickHouse 写入、WebSocket 和 canonical Map 继续运行。界面显示新增 key 的 `N buffered`；Resume 切回最新 rows 并恢复跟随。查询 identity 变化解除暂停。

### 可取消重连

```text
connecting --onopen首次--> connected，不补历史
connected --close/error--> disconnected -> 100ms 后 connecting
连续失败 -> 200ms、400ms、800ms、1600ms、之后封顶 2000ms
重连 open -> failedAttempts=0 -> connected
         -> 注入 generation=0/from=0/through=MAX_SAFE_INTEGER 的 full-Session gap
close() -> cancelled=true，清 timer、关 socket；之后不再连接
```

`onerror` 只标 error，实际重连由 onclose 调度。close cleanup 的 active 标记另防止 App 已取消的 callback 写状态。首次 open 不自动补，之后每次成功重连都 full-Session reconciliation，因为 Hub 没有 replay。

### Gap 规范化

`ranges[]` 非空时优先使用。否则从顶层 generation/from/through/lastSequence 形成一个 range；generation=0 是跨代 wildcard。旧式显式全零 range 且 lastSequence>0 时，按 `[lastSequence,MAX_SAFE_INTEGER]` 处理，避免把它当作空范围。所有 range 双端包含；候选还必须属于 gap.sessionID。

**当前真实 wire 与上述前端读取不一致**：Server 对没有 JSON tags 的 `traffic.GapRange` 输出大写 `Generation/FromSequence/ThroughSequence`，而这里读取小写 `generation/fromSequence/throughSequence`。任何非空 `ranges` 都直接返回，不再回退有效的顶层单代字段；因此真实 Hub 的单代和多代 compacted Gap 都可能得到 undefined range、匹配零行却仍显示恢复完成。重连生成的无 `ranges` full-Session gap 是独立路径，不受此缺陷影响。详见[第 11 卷第 5.3 节](11-live-delivery.md#53-当前实际-json-标签缺口)与[第 20 卷 COR-06](20-limitations-and-roadmap.md#202-必须后续修正正确性与合同)。

### Recovery 精确算法与界限

```text
receiveGap(g):
  若已有 outstanding 或正在恢复：
    按 sessionID + JSON(ranges) 去重
    已有 full-Session queued gap 则忽略较窄新 gap
    queued 达到 16 个时，替换为同 Session 的一个 full-Session gap
    否则入队并按 Session/首 range 的 generation/from/through 排序
  否则 outstanding=g 并启动 runRecovery(g)

runRecovery(g):
  若已有 recovery 则返回
  固定 from=1970-01-01T00:00:00.000Z，to=本次开始时的 now
  cursor=空；collected=空；期间 live 包进入最多 5000 的 recoveryPackets
  循环：
    HTTP listPackets(当前 filters + namespace + g.sessionID + from/to,
                     cursor, limit=1000)
    校验 authGeneration/queryGeneration 未变
    在浏览器按 g.ranges 和当前 filters 过滤每页，range 不传给 Server
    每页 merge 进最多 5000 的 collected
    若 nextCursor 等于当前 cursor，报 recovery cursor did not advance
    直到没有 nextCursor
  全部页成功后才 upsert collected，再清 outstanding、合并恢复期 live buffer
  成功后取最早 queued gap；失败保留 outstanding 和 Retry，不泄露部分 collected
```

成功文案的 `N packets loaded` 是有界 recovered window 中此前 canonical Map 不存在的新 key 数，不是缺口内历史总行数。失败时先重试最早 outstanding，再处理 queued。identity 变化同步清 recovering/outstanding/queued/live buffer。

“bounded”仅指 canonical/collected/live buffer 各 5000、queued gap 16 加 1 outstanding；没有总页数、请求数、扫描字节数或 recovery deadline。它可能从 epoch 扫描到 now 的大量无关行，且依赖 cursor 最终结束。

## 16.9 详情、messages、hex 与 PCAP 警告

只有点击/键盘选中 packet 后才调用 detail endpoint；最新 detail ticket 获胜。403 明示需要 viewpayload；rawBase64 缺失显示权限或未保留提示；非法 base64 显示编码错误。详情在 pending 时保留选中包基础信息，但隐藏 hex。

`ProtocolTree` 默认折叠 object/array；合法 range 要求 offset 非负整数、length 正整数。带 range 的节点可选择 bytes，并隐藏重复 offset/length/value 子项；path 是点分字段路径。`HexView` 每行 16 bytes，offset 为 8 位小写 hex，byte 为两位小写 hex，ASCII 只显示 32..126，其余为 `.`，字段选择同时高亮 hex 与 ASCII；空 bytes 显示 `No raw bytes.`。

Messages 以 `(sessionID,generation,flowID,messageSequence)` 为 React key。标题依次尝试 method+target、DNS query/type/rcode、HTTP status、protocol；latency ns 转 ms，整数不补小数，否则三位小数。`packetSequences` 只是逗号文本，不是可点击“跳包链接”。

PCAP 初始范围为最近 15 分钟；未编辑时每次导出重新计算 now-15m..now，任一输入编辑后使用自定义值。只传 namespace、Session、当前 applied generation 和 from/to，不带其他 packet filters。成功后创建 Object URL、点击 `kubecap-{session}.pcap`、下一宏任务前 revoke；missing/truncated 形成持久警告，明确文件只含可用且获授权 raw。403 显示 viewpayload 要求，其他错误保留通用失败信息。

## 16.10 全部异步代次防护与已知 Session 缺口

| 异步路径 | 当前 guard | 失效 owner/时机 |
| --- | --- | --- |
| 资源轮询 | authGeneration + namespaceGeneration + latest resource ticket | 登录、logout、namespace、effect cleanup |
| 创建后刷新 | 提交 epoch + 同一 epoch 的 resource guard | App 在 await 前后核对 |
| PolicyForm | auth/namespace/activeNamespace 字符串 epoch | 组件 success/error/finally 均核对 |
| Packet snapshot | authGeneration + queryGeneration + active query identity + pending count | auth、namespace、filters、Session 查询身份 |
| Gap recovery | authGeneration + queryGeneration | identity/query 变化清队列和 buffer |
| Packet detail | detailRequest latest ticket + authGeneration | 新选择、Apply filters、登录/logout |
| PCAP export | exportRequest + authGeneration | 新导出、Session、namespace、identity |
| Live callback | effect `active` + connectLive `cancelled` + 当前 Session/filter | effect cleanup、socket close |

**当前正确性缺口**：Session 下拉切换只执行 `invalidateExport()`、`setSession()` 和 `setSelected(null)`，没有递增 `detailRequest`。因此旧 Session 的 pending detail 在新 Session 下仍可能通过 auth/ticket guard 并重新 `setSelected`。现有乱序和 logout 测试不覆盖这个序列；后续修正必须把 Session identity 纳入 detail 失效条件并添加回归，见[限制与路线图](20-limitations-and-roadmap.md)。

## 16.11 并发、资源、安全与错误边界

浏览器 JS 在单线程事件循环运行，但 Promise、timer、WebSocket callback 可交错； correctness 依赖单调 ref、ticket、effect cleanup 和“成功后才发布私有 collected”，不依赖锁。Map/ref 由 App 独占；connectLive 返回的 close 拥有 socket/timer 清理；recovery owner 拥有 outstanding/queued；Object URL 由导出路径延迟释放。

资源常量为 poll 2s、普通页/messages 200、recovery 页 1000、canonical/collected/live buffer 各 5000、queued gaps 16+1、reconnect 100ms..2s、虚拟行 38/overscan 12。普通 snapshot 和 recovery 请求没有客户端 AbortController/deadline；其失效只阻止旧结果写状态，不保证网络请求被取消。

安全上，UI 不保存 bearer；live 即使调用方有 viewpayload 也只显示 Server 已脱敏 DTO；详情/raw/PCAP 依靠 Server 权限。前端 403 文案不是授权判断。namespace、过滤、policy 名称和时间的 HTML 校验不能替代 Server 严格校验。Server 错误、原始 payload 和 headers 不应被写入额外客户端遥测；当前没有此类遥测。

## 16.12 端到端顺序示例

```text
用户 -> LoginForm: token
LoginForm -> App: await onLogin(trim(token))
App -> Server: POST /api/v1/auth/token（浏览器 Origin + same-origin cookies）
Server --> App: identity/groups/expires/csrfToken
App -> Server: 并行 GET sessions/workloads/policies/messages(namespace=shop)
用户 -> PolicyForm: Deployment/web、auto、snapLen=2048、storeRaw=true
PolicyForm -> App -> Server: POST /api/v1/policies?namespace=shop + CSRF
App -> Server: 同 epoch 立即刷新，之后每 2s 轮询资源
用户 -> App: 选择 Session S
App -> Server: GET packets?namespace=shop&session=S&limit=200
App -> Server: WebSocket /api/v1/live?namespace=shop&session=S
Server --> App: batch[p1,p2]（持久化成功后、脱敏）
App -> App: 按完整 key 合并、排序并截到 5000
Server --> App: gap(S,g=2,[41,42])
App -> Server: 从 epoch 到 now，limit=1000，耗尽 cursor 并本地筛 range
App -> App: 全页成功后合并 recovered 和恢复期间 live
用户 -> App: 选择 p2 -> detail/raw -> method byte range -> hex/ASCII 高亮
用户 -> App: 导出显式范围 + CSRF -> Blob + missing/truncated 持久警告
```

Server 侧状态码、SAR 和 PCAP 预提交校验见[总规范](../technical-spec.md)；执行证据见[验证分册](19-verification-and-acceptance.md)。

## 16.13 测试与证据边界

| 层级 | 文件与代表场景 | 当前结论 |
| --- | --- | --- |
| Vitest App | `web/src/App.test.tsx`：gap/ranges/cursor、5000 上限、暂停、filter、pending snapshot 合并、resource epochs、policy deferred 六组、detail 乱序/logout、export 六组、Session 健康和消息；ranges 使用小写合成 fixture | 当前 CI Web job 通过；不能外推 Session detail 缺口已测，也不能证明真实 Server 大写 GapRange JSON 可恢复。 |
| Vitest client | `web/src/api.test.ts`：cookie、CSRF、query、ApiError、detail 编码、PCAP DTO、100ms 重连/full gap、batch 顺序 | 当前 CI 通过。 |
| 组件 | HexView、LoginForm、PacketTable、PolicyForm、ProtocolTree 对应测试 | 当前 CI 通过；合计 7 文件、67 个展开场景。 |
| Playwright | `web/e2e/analyzer.spec.ts`：真实 production Router + 嵌入 UI + fake K8s/Store/Hub；完整分析/导出与 viewtraffic-only 两流程；gap 是没有 `Ranges` 的 legacy 顶层路径 | 当前 CI 通过；不是 Kind 浏览器测试，也不覆盖 compacted ranges。 |
| Kind/性能 | 真实 Kind HTTPS/forwarding 和性能内嵌 Playwright counters | 见[验证分册](19-verification-and-acceptance.md)。 |
| 可选 Node fixture | `web/src/api.test.mjs` 两个 Node tests，不在 Vitest include/CI | **RED**：第 37 行把 PCAPExport object 当 Blob 调 `arrayBuffer()`；应读取 `.blob`。不得宣称所有 Web 测试通过。 |

NOT VERIFIED 包括真实 Server JSON→浏览器的单代和多代 compacted Gap recovery、Session 切换时 pending detail 的专门回归、真实多浏览器矩阵、普通完整分页和 Wireshark 打开 PCAP。67/67 与 2/2 不能覆盖这些项，也不能把 RED fixture 改写成 PASS。COR-06 需要同时修正 wire 字段并添加这两类真实链路回归，不能只改 fixture。

## 16.14 已知限制与源码索引

当前限制包括：普通 packets/messages 单页、message filters 子集、恢复无时间/请求上界、packetSequences 不可点击、Policy UI 只创建、无前端到期计时/统一 401 登出、PCAP 没有 manifest、Session detail guard 缺口，以及 **GapRange JSON casing 正确性缺口（COR-06）**。后者使真实单代/多代 Hub compacted Gap 可能错误完成为空恢复，详见[第 20 卷](20-limitations-and-roadmap.md#202-必须后续修正正确性与合同)。它们是当前行为，不是待办占位或理想保证。

一手源码：[App](../../web/src/App.tsx)、[REST/live client](../../web/src/api.ts)、[DTO](../../web/src/types.ts)、[PolicyForm](../../web/src/components/PolicyForm.tsx)、[PacketTable](../../web/src/components/PacketTable.tsx)、[ProtocolTree](../../web/src/components/ProtocolTree.tsx)、[HexView](../../web/src/components/HexView.tsx)、[LoginForm](../../web/src/components/LoginForm.tsx)、[嵌入入口](../../web/embed.go)、[浏览器测试](../../web/e2e/analyzer.spec.ts)。CLI 打开方式见[CLI 与部署](17-cli-and-deployment.md)，指标和故障处理见[观测与运行手册](18-observability-and-runbook.md)。
