---
title: HTTP、WebSocket 与静态分析器 API
date: 2026-12-03
status: 当前实现（as-built）
scope: 全部应用路由、参数、DTO、过滤/游标、Policy JSON、Session membership、探针、SPA 与错误映射
---

# 13. HTTP、WebSocket 与静态分析器 API

## 13.1 目的、范围与边界

本卷给出 `serverapi.NewRouter` 的完整公开 HTTP 面和当前 DTO。产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`，`3d9b72e` 仅调整测试等待条件。调用方是 React SPA、CLI policy client 和直接 HTTP 客户端；被调用方是 Kubernetes TokenReview/SAR、Kubernetes CRD/apps API、ClickHouse Store 和 live Hub。

认证、SAR 算法、Cookie、Origin/CSRF 与脱敏细节见[第 12 卷](./12-authentication-authorization.md)。PCAP 的快照、spool 和字节格式见[第 14 卷](./14-pcap-export.md)。平台 TLS 不属于应用 HTTP JSON 路由，见[第 15 卷](./15-platform-tls.md)。跨模块生命周期见[总规范](../technical-spec.md#416-完整-http-路由过滤与-dto)。

非目标：任意 SQL、任意 Kubernetes proxy、通用 CORS、CRD 全量管理 UI、普通消息的 cursor 分页、Server 多副本会话、GraphQL 或 pcapng。下表中的“认证”特指有效 `kubecap_session` Cookie，普通请求不能用 Authorization bearer 替代。

## 13.2 监听器、通用响应与依赖失败

生产应用监听器为明文 HTTP `--listen=:8080`；外部 HTTPS 由 Ingress 终止。`ReadHeaderTimeout=5s`、`IdleTimeout=90s`，没有整体 `ReadTimeout` 或 `WriteTimeout`。独立 admin listener 默认绑定 `POD_IP:9090`，只有无认证、无 TLS 的 `GET /metrics`；应用 8080 不注册该路由。

所有经过应用 Router 的响应及静态 GET 设置：

```http
X-Content-Type-Options: nosniff
Cache-Control: no-store
```

常规 JSON 由 `json.Encoder` 编码，`Content-Type: application/json`。常规错误 DTO 为：

```json
{"error":{"message":"namespace access denied"}}
```

Go `ServeMux` 的未知路由、方法不匹配和自动路径处理仍可能产生标准 404/405 或非上述 JSON 响应；不能把所有 404/405 都当成 KubeCAP 业务错误。没有通用 OPTIONS 路由或 CORS 成功 header。

| 公共门 | 状态与固定消息 |
| --- | --- |
| 无 session Cookie | 401 `authentication required` |
| session 无效/过期 | 401 `session expired or invalid` |
| session-authenticated 路由的 Authenticator/Sessions 未配置 | 503 `authentication unavailable` |
| namespace 为空 | 400 `namespace is required` |
| Authorizer 未配置 | 503 `authorization unavailable` |
| SAR API 错误/nil | 503 `authorization check unavailable` |
| SAR 明确拒绝 | 403 `namespace access denied` |
| Store 未配置 | 503 `ClickHouse store unavailable` |
| Kubernetes client 未配置 | 503 `Kubernetes client unavailable` |

上述 Authenticator/Sessions 503 是 `authenticate` 包裹的 session-authenticated 路由的依赖检查。登录本身只显式处理 `Authenticator == nil` 并返回同一 503；不要据此宣称 Authenticator 非 nil、Sessions 为 nil 的不受支持部分构造也能被登录路径安全处理。生产装配会一起构造二者。

请求 context 传入 SAR、Kubernetes 和 Store。服务端没有为普通查询另设固定查询 deadline；依赖实现和客户端断开决定取消。

## 13.3 完整路由清单

| 方法与路径 | 查询/body | 成功响应 | 认证与授权摘要 |
| --- | --- | --- | --- |
| `POST /api/v1/auth/token` | JSON `{token}`；必须有允许 Origin | 200 auth DTO | TokenReview；登录限流；无既有 session |
| `POST /api/v1/logout` | 无定义 body；Origin+CSRF | 204 空 | 有效 session；无 SAR |
| `GET /api/v1/workloads` | `namespace` | 200 `{workloads}` | viewtraffic + 四项 apps SAR |
| `GET /api/v1/policies` | `namespace` | 200 `{policies}` | viewtraffic |
| `POST /api/v1/policies` | `namespace` 可在 query/body；严格 Policy JSON | 201 CapturePolicy | Origin+CSRF；capture |
| `PUT /api/v1/policies/{name}` | query `namespace`；严格 Policy JSON | 200 CapturePolicy | Origin+CSRF；capture；仅替换 spec |
| `DELETE /api/v1/policies/{name}` | query `namespace`；Origin+CSRF | 204 空 | capture |
| `GET /api/v1/sessions` | `namespace` | 200 `{sessions}` | viewtraffic |
| `GET /api/v1/packets` | 第 13.7 节全部参数 | 200 `{packets,nextCursor?}` | viewtraffic；viewpayload 决定 full/redacted |
| `GET /api/v1/packets/{id}` | `namespace` | 200 packetDTO | 同上；viewpayload 才读 raw |
| `GET /api/v1/protocol-messages` | 第 13.9 节参数 | 200 `{messages}` | viewtraffic；viewpayload 决定 full/redacted |
| `GET /api/v1/export.pcap` | `namespace,session,from,to`；可选 `generation` | 200 classic PCAP | session；特殊 Origin/CSRF；viewpayload |
| `GET /api/v1/live` | `namespace,session`；显式 Origin | WebSocket 101 后 JSON text | viewtraffic；namespace 内 membership |
| `GET /healthz` | 无 | 200 health JSON | 无认证/SAR |
| `GET /readyz` | 无 | 200 或 503 readiness JSON | 无认证/SAR |
| `GET /metrics` | 无 | Prometheus text | **只在独立 admin listener** |
| 其他非 API `GET` | 静态路径 | 文件或 SPA index | 无认证；数据 API 仍受保护 |

未列出的 policy PATCH、packet 写、Session 写、export POST 等接口不存在。未知 query 参数通常被忽略，而不是形成通用严格 query schema。

## 13.4 登录、logout 与 auth DTO

登录 body 最大 16 KiB，以 `DisallowUnknownFields` 解码一个 JSON 值并拒绝尾随第二个值；正常请求对象只允许 `token`：

```json
{"token":"kubernetes-bearer-token"}
```

顶层 `null` 是 decoder 边界例外：它通过 JSON 解码、消耗登录额度，再以空白 token 走统一 401 认证失败，不是 `invalid login JSON`。

成功响应字段为：

| 字段 | JSON 类型 | 来源/用途 |
| --- | --- | --- |
| `identity` | string | TokenReview `status.user.username` |
| `groups` | string[] | TokenReview 返回的完整有序 groups |
| `expires` | RFC3339 时间字符串 | Server 分配的约 8 小时到期时间 |
| `csrfToken` | string | 43 字符 RawURL-base64 随机值，同时写入非 HttpOnly Cookie |

Server 同时设置 `kubecap_session` 与 `kubecap_csrf`，不回显 bearer token。logout 只删除当前 session/CSRF 并清 Cookie，成功无 response body。详细容量和失败顺序见[第 12 卷](./12-authentication-authorization.md#123-登录tokenreview-到-opaque-session)。

## 13.5 Workload、Policy 与 Session 资源

### 13.5.1 Workloads

`GET /api/v1/workloads?namespace=shop` 先做 core `pods/viewtraffic`，再按顺序检查 apps `deployments/get`、`deployments/list`、`statefulsets/get`、`statefulsets/list`。五项全部允许后才 List Deployments，再 List StatefulSets。任一拒绝/故障不会退化为只返回一种 workload。

DTO 仅含：

```json
{
  "workloads": [
    {"kind":"Deployment","namespace":"shop","name":"web"},
    {"kind":"StatefulSet","namespace":"shop","name":"database"}
  ]
}
```

输出先为 API 返回的 Deployments，再为 StatefulSets；代码不额外按名称排序。backend List 失败分别为 503 `could not list Deployments` 或 `could not list StatefulSets`。

### 13.5.2 Policy 请求 JSON

POST/PUT 接收的不是任意完整 Kubernetes YAML 文档，而是严格 JSON DTO：

```json
{
  "metadata": {"name":"web-observe","namespace":"shop"},
  "spec": {
    "workloadRef": {"kind":"Deployment","name":"web"},
    "captureMode": "auto",
    "interface": "any",
    "filter": {
      "protocols": ["tcp","udp"],
      "sourceCIDRs": ["10.0.0.0/8"],
      "destinationCIDRs": ["2001:db8::/32"],
      "sourcePorts": [{"first":1024,"last":65535}],
      "destinationPorts": [{"first":53,"last":53},{"first":8080,"last":8080}]
    },
    "bpfFilter": "",
    "snapLen": 2048,
    "storeRaw": true,
    "maxPacketsPerSecond": 1000,
    "maxBytesPerSecond": 1048576
  }
}
```

正常顶层对象只允许 `metadata` 和 `spec`；直接在该 HTTP body 加 `apiVersion/kind/status` 会因未知字段失败。body 最大 1 MiB，以 `DisallowUnknownFields` 解码一个 JSON 值并拒绝尾随第二个 JSON 值。解析错误为 400 `invalid policy JSON`，多值为 400 `policy body must contain one JSON object`。不强制 Content-Type。Go decoder 也接受顶层 `null`：POST 会继续进入 namespace/name/spec 校验，PUT 会以 path/query 选择对象并继续后续 spec 校验，而不是把它们作为 `invalid policy JSON` 拒绝。

`metadata` 解码使用 Kubernetes `ObjectMeta`，但持久化规则如下：

- **Create**：只保留 `metadata.name/namespace` 与 `spec`，客户端 labels、annotations、ownerReferences 等被丢弃；返回 API 创建的 CapturePolicy。
- **Update**：目标由 path name 和 query namespace 决定；body metadata 不改名、不迁 namespace。先 GET 原对象，再 DeepCopy、仅替换 spec，因此既有 labels/annotations/resourceVersion 等保留。
- POST 同时有 query/body namespace 且不同，返回 400 `request and body namespaces differ`；只有一个时使用该值。PUT 不用 body namespace 选择目标。
- name 是 DNS1123 subdomain，namespace 是 DNS1123 label；非法输入 400，消息包含具体 Kubernetes validation 文本。

### 13.5.3 Policy spec 默认值与校验

| 字段 | 默认/类型 | 当前 API 校验 |
| --- | --- | --- |
| `workloadRef.kind/name` | 无默认 | 仅 Deployment/StatefulSet；name 非空；更新时整个 workloadRef 不可变 |
| `captureMode` | 空 -> `auto` | `auto`、`ebpf`、`libpcap` |
| `interface` | 空 -> `any` | 非 any 属 libpcap-only |
| `filter.protocols` | 空 | 最多 16；大小写不敏感的 tcp/udp/icmp/icmp6；原字符串保留 |
| `sourceCIDRs/destinationCIDRs` | 空 | 各最多 16；`netip.ParsePrefix` |
| `sourcePorts/destinationPorts` | 空 | 各最多 16；闭区间，first!=0、first<=last；uint16 限定 <=65535 |
| `bpfFilter` | 空 | 非空属 libpcap-only；Server 不预编译语法、不限制独立长度（仍受 body 1 MiB 限制） |
| `snapLen` | nil -> `2048` | 显式 0 保留为完整包；否则 64..MaxUint32；eBPF 只允许 64..2048 |
| `storeRaw` | nil -> `true` | 显式 false 保留；只影响持久化 |
| `maxPacketsPerSecond` | 0 -> `1000` | 默认后必须非零；无最大值 |
| `maxBytesPerSecond` | 0 -> `1048576` | 默认后必须非零；不是 unlimited |

五类过滤列表各自最多 16，不是合计 16。`bpfFilter!="" || snapLen==0 || snapLen>2048 || interface!="any"` 都属 libpcap-only；显式 eBPF 与任一组合为 400 `requested options require libpcap`。API 预检假定两种引擎都可用，不读取目标节点实时能力，也不要求先 GET workload 存在。

POST 的顺序是 Origin/CSRF → JSON → namespace 合并 → capture SAR/Kubernetes 可用性 → 名称/default/spec → Create。PUT 是 Origin/CSRF → capture SAR/Kubernetes 可用性 → path 名称 → JSON → GET → update guard/default/spec → Update。因此某些非法 body 与授权失败同时存在时，两者暴露顺序不同。

Kubernetes 错误映射：

| 后端错误 | HTTP/消息 |
| --- | --- |
| NotFound | 404 `capture policy not found` |
| AlreadyExists | 409 `capture policy already exists` |
| Conflict | 409 `capture policy changed; retry the update` |
| Invalid/BadRequest | 400，使用 `could not create/read/update/delete capture policy` 中对应文案 |
| 其他 | 503，同样使用通用操作文案 |

只有成功 create/update/delete 写 `policy_change` audit。直接 Kubernetes 写入不具备上述全部补充校验，可能延后到 Session `Failed/InvalidConfiguration`。

### 13.5.4 Policy/Session list 与 Session DTO

`GET /policies` 和 `GET /sessions` 返回 Kubernetes 对象数组，不在 Server 中重排或拆成分页：

```text
{"policies":[CapturePolicy,...]}
{"sessions":[CaptureSession,...]}
```

CapturePolicy 响应包含标准 `apiVersion/kind/metadata/spec/status`；status 只有 `conditions[]`。CaptureSession 的公开结构为：

| 字段 | 内容 |
| --- | --- |
| `metadata` | 标准 name/namespace/labels/annotations/resourceVersion 等 |
| `spec` | `policyRef,podUID,podName,nodeName` |
| `status.phase` | Pending/Running/Degraded/Completed/Failed |
| `status.sessionID` | Pod 抓包生命周期 UUID |
| `status.agentName` | 最近选择的 Agent |
| `status.captureMode/fallbackReason` | 可信 Info 报告的实际模式与回退原因 |
| `status.generation` | capture generation，不是 metadata.generation |
| `status.received/written/dropped` | 跨代定期投影计数 |
| `status.transportLossUnknown` | 粘滞的末端交付不可判定位 |
| `status.conditions[]` | 标准 condition；Ready=True 当且仅当 Running |

`omitempty` 字段在零值时可省略。当前没有 `lastStatsTime`。list backend 错误分别为 503 `could not list capture policies`、`could not list capture sessions`。

## 13.6 公共时间、数值与 limit 解析

packets/messages/export 共用以下基础函数：

- `from/to` 优先尝试十进制 Unix 秒整数，再尝试 RFC3339Nano；成功统一转 UTC。
- packets/messages 缺 `to` 时使用 `time.Now()`，缺 `from` 时使用 `to-15m`；export 不允许默认。
- 两端均存在时必须 `from<to`，否则 400 `from must be before to`。
- `generation/flowID` 是十进制 uint64；负值/溢出/非数字为 400。0 是解析上合法的值。
- 端口是十进制 uint16；超过 65535 为 400 `invalid port`。查询函数没有额外拒绝 0。
- `limit` 缺省 200；显式值必须为正整数，>1000 截为 1000，其他非法值为 400 `limit must be a positive integer`。
- IP、protocol、workload 等字符串不做额外 IP/枚举预解析，交给固定 Store 条件。

Go `url.Values.Get` 对重复参数使用第一个值。业务代码没有为未知参数或重复参数建立通用拒绝规则。

## 13.7 Packet list：过滤、顺序与 cursor

### 13.7.1 参数到 Store 的映射

| query | Store 字段/语义 |
| --- | --- |
| `namespace` | 必需；强制进入 canonical packet 条件 |
| `session` | sessionID；ClickHouse UUID 条件 |
| `generation` | generation 等值 |
| `workloadKind`,`workloadName` | 等值 |
| `pod` | podName；为空时接受 `podName` 别名 |
| `protocol` | transportProtocol 等值，大小写由存储值决定 |
| `q` | summary 不区分大小写包含 |
| `ip` | srcIP OR dstIP |
| `srcIP`,`dstIP` | 分别等值 |
| `port` | srcPort OR dstPort |
| `srcPort`,`dstPort` | 分别等值 |
| `from`,`to` | `eventTime>=from && eventTime<to` |
| `limit` | 默认 200、cap 1000 |
| `cursor` | RawURL-base64 JSON 四元组，见下文 |

过滤在 canonical ranking 前应用：按包键 `(sessionID,generation,sequence)` 分区，以全部非 key 列确定性 DESC 选 rank=1。最终按 `(eventTime,sessionID,generation,sequence)` ASC；cursor 在 canonical 后、LIMIT 前要求同四元组严格 `>`。所有用户值为 named parameters，不拼接 SQL。

cursor 解码后是 Go 默认字段名的 JSON：

```json
{"EventTime":"2026-12-03T00:00:01Z","SessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","Generation":2,"Sequence":43}
```

再经 `base64.RawURLEncoding`。非法 base64/JSON、空 SessionID 或零 EventTime 为 400 `invalid cursor`。解码不禁止额外 JSON 字段。返回行数等于请求 limit 且非空时生成 `nextCursor`，不额外探测下一页，因此恰好末页也可能多给一个最终返回空页的 cursor。

API 对 backend 返回的 `metadata.namespace` 另做不一致行过滤；真正 namespace 隔离仍由 SQL 强制。`nextCursor` 依据 Store 原始返回行数计算，而不是该防御性后过滤后的 DTO 数量。

### 13.7.2 packetDTO

| 字段 | 类型/规则 |
| --- | --- |
| `id` | RawURL-base64(`sessionID:generation:sequence`) |
| `sessionID`,`namespace`,`timestamp` | string；timestamp 为 UTC RFC3339 JSON 时间 |
| `generation`,`sequence` | JSON number，uint64 值；JS 调用方须注意超 safe integer 的通用精度边界 |
| `workloadKind`,`workloadName`,`podName` | omitempty string |
| `source`,`destination` | 无 IP 为空；无 port 为 IP；有 port 用 `net.JoinHostPort`，IPv6 加方括号 |
| `protocol`,`summary` | string；protocol 来自 transportProtocol |
| `length` | originalLength；为 0 时回退 capturedLength |
| `capturedLength`,`originalLength` | uint32 |
| `direction`,`layers`,`parseError` | omitempty |
| `details` | 解码后的 JSON 值；空/首值解析失败为 `{}` |
| `rawBase64` | omitempty；仅 detail 且 viewpayload/raw 存在时出现，standard base64 |

无 viewpayload 时 details 递归脱敏；有权限时历史 details 不脱敏。list 不读取 raw，所以永远没有 rawBase64。普通 Store 查询错误为 503 `packet query unavailable`，不泄露 SQL。

成功示例：

```json
{
  "packets": [{
    "id":"M2Q2ZjJiNzAtMmM2NC00YzgyLTlmMmUtZTZlMjM2YTlkYjUxOjI6NDM",
    "sessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51",
    "generation":2,
    "sequence":43,
    "namespace":"shop",
    "workloadKind":"Deployment",
    "workloadName":"web",
    "podName":"web-abc",
    "timestamp":"2026-12-03T00:00:01Z",
    "source":"10.0.0.1:12345",
    "destination":"10.0.0.2:80",
    "protocol":"TCP",
    "length":100,
    "capturedLength":100,
    "originalLength":100,
    "direction":"ingress",
    "summary":"TCP 10.0.0.1:12345 -> 10.0.0.2:80",
    "details":{"frame":{"value":"Captured frame","offset":0,"length":14,"capturedLength":100,"originalLength":100,"linkType":1}}
  }]
}
```

## 13.8 Packet detail 与 raw 失败路径

`GET /api/v1/packets/{id}?namespace=shop` 先解 ID，再用 `namespace + session + generation + sequence + Limit=1` 精确查询。解析器兼容 RawURL-base64 和同格式明文 `session:generation:sequence`；必须恰好三段、session 非空，generation/sequence 为 uint64。错误为 400 `invalid packet ID`，找不到为 404 `packet not found`。

```text
viewtraffic SAR 必须通过
viewpayload=false -> 返回脱敏 metadata，不调用 ReadRawPacket
viewpayload=true  -> 查 metadata，再 ReadRawPacket(key)
                     raw not found -> 200 metadata，无 rawBase64
                     其他 raw 错误 -> 500 raw packet unavailable
```

Store 的 raw 读取以 canonical metadata INNER JOIN canonical raw，孤儿 raw 不可读。Store 方法本身无 namespace 参数，因此 HTTP 先在同一授权 namespace 找 packet 是必要的调用顺序，不能绕过该 handler 直接以 key 作为授权证明。

## 13.9 Protocol messages

支持 `namespace,session,generation,flowID,protocol,from,to,limit`，没有 cursor。时间和 limit 默认与 packets 相同。消息必须以其触发包键 `(sessionID,generation,sequence)` 属于授权 namespace 的 canonical selected packet；此外 `messageTimestamp` 也必须位于 `[from,to)`，所以 packet eventTime 与 messageTimestamp 两个条件同时存在。

消息按 `(sessionID,generation,flowID,messageSequence)` 选 canonical 版本，最终按 `(messageTimestamp,sessionID,generation,flowID,messageSequence)` ASC。Store 错误为 503 `protocol-message query unavailable`。

messageDTO 字段为：

```json
{
  "messages":[{
    "sessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51",
    "generation":2,
    "sequence":43,
    "flowID":42,
    "messageSequence":1,
    "timestamp":"2026-12-03T00:00:01Z",
    "protocol":"HTTP/1.1",
    "direction":"ingress",
    "method":"GET",
    "target":"/orders",
    "details":{"kind":"request","method":"GET","target":"/orders","body_bytes":11},
    "packetSequences":[43]
  }]
}
```

可选字段为 `requestMessageSequence,method,target,httpStatus,dnsQuery,dnsType,dnsResponseCode,latencyNanos,packetSequences`；其中 latencyNanos=0 也会因 `omitempty` 省略。`details` 始终存在。无 viewpayload 时顶层 target/details 脱敏，但 method/status/DNS/latency 等 metadata 保留。

## 13.10 PCAP 与 live 公开合同

PCAP 只接受第 14 卷列出的显式范围，不提供 packet filters 或分页。成功 Content-Type 为 `application/vnd.tcpdump.pcap`，缺失/截断通过 response headers 表示；其他状态不与普通 JSON 查询混用。完整算法见[第 14 卷](./14-pcap-export.md)。

WebSocket 建连要求有效 session、`namespace/session`、显式允许 Origin、viewtraffic 和 namespace 内 CaptureSession membership。membership 是 List 后任一 `status.sessionID` 相等，不限制 phase；不匹配为 404 `capture session not found`，List 失败为 503 `could not validate capture session`，Hub 未配置为 503 `live delivery unavailable`。

升级后只发送 JSON text：

```json
{"type":"packet","packet":{"id":"M2Q2ZjJiNzAtMmM2NC00YzgyLTlmMmUtZTZlMjM2YTlkYjUxOjI6NDM","sessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","generation":2,"sequence":43,"namespace":"shop","timestamp":"2026-12-03T00:00:01Z","source":"10.0.0.1:12345","destination":"10.0.0.2:80","protocol":"TCP","length":100,"summary":"TCP","details":{}}}
```

```text
{"type":"batch","packets":[packetDTO,packetDTO]}
```

```json
{"type":"gap","sessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","generation":2,"fromSequence":41,"throughSequence":42,"lastSequence":42,"ranges":[{"Generation":2,"FromSequence":41,"ThroughSequence":42}]}
```

batch 最多 64 包；只合并且前已经排队的单包，不为凑批等待，遇 gap/预批保持顺序。多代 gap 的顶层 generation/from/through 为零，恢复方需要 ranges；lastSequence 只是最大 through 的兼容 alias。所有 live packet 始终脱敏。认证和 SAR 只在握手执行，详见[第 12 卷](./12-authentication-authorization.md#129-websocket-认证时序与资源边界)。

**当前 ranges 编码存在字段名不一致**：`traffic.GapRange` 没有 JSON tags，所以实际序列化字段是 `Generation/FromSequence/ThroughSequence`，如上例；顶层 gap 字段由 handler 手工写成小写。`web/src/types.ts` 和 `App.gapRanges` 却读取 `generation/fromSequence/throughSequence`，并对任何非空 `ranges` 直接返回、不回退顶层字段。因此真实单代和多代 ranges 在浏览器中都可能含 undefined 值、错误筛选为零行却仍显示恢复完成。现有小写前端 fixture、仅顶层字段的 Server 测试和无 ranges 的 Playwright legacy gap 都没有覆盖真实 Server JSON→浏览器单代/多代 recovery。这是第 20 卷 COR-06 的正确性修正项，不能把 ranges 当作当前已一致的前后端合同。

## 13.11 Health、readiness 与静态 SPA

### 13.11.1 探针

`GET /healthz` 固定 200：

```json
{"status":"ok"}
```

`GET /readyz` 无认证，创建一个共享 3 秒 context，依次执行：

1. 注入的 `KubernetesReadiness`，否则用 Kubernetes client `List(CaptureSessionList, Limit=1)`；二者都缺则 false。
2. 注入的 `ClickHouseReadiness`，否则若 Store 实现 `Ping(context.Context)` 则 Ping；都缺则 false。

成功为 200：

```json
{"status":"ready","kubernetes":true,"clickhouse":true}
```

任一失败为 503，例如：

```json
{"status":"unavailable","kubernetes":true,"clickhouse":false}
```

两个检查共享而不是各享 3 秒；前一个耗尽 context 会直接影响后一个。health 不证明依赖可用。

### 13.11.2 嵌入文件与 fallback

`withStatic` 从 `web/embed.go` 的 `web/dist` 建只读 `fs.FS`。仅非 API GET 进入静态路径：

```text
isAPI = path == /api 或以 /api/ 开头，或 path 为 /healthz、/readyz
非 GET 或 isAPI -> 应用 mux，不做 SPA fallback
GET:
  name = path.Clean("/"+URL.Path) 去前导 /
  name 非空且对应存在的普通文件 -> FileServer 原路径
  否则 clone request，把 URL.Path 改为 "/"，返回 index.html
```

因此 `/` 和 `/analyzer/packets` 返回 SPA；`/api/v1/not-a-route` 与非 GET `/analyzer/packets` 是标准 404，不返回 index。静态页可公开读取，但不泄露数据；认证仍由 API 强制。通用 no-store/nosniff 同样应用于静态 GET。

## 13.12 状态、错误汇总与具体失败示例

| 状态 | 当前使用场景 |
| --- | --- |
| 400 | 缺 namespace/session/显式 export 时间；时间/uint/port/limit/cursor/packet ID 错误；严格 JSON；K8s Invalid/BadRequest |
| 401 | 缺/无效 session；登录 TokenReview/空白 token/未认证统一失败 |
| 403 | SAR 拒绝；Origin/CSRF 失败 |
| 404 | Policy/packet/export 无记录；live membership 不存在；未知路由标准 404 |
| 405 | 已注册 path 的方法不匹配，由 ServeMux 决定响应形 |
| 409 | Policy AlreadyExists/Conflict；export 全缺 raw 或 mixed link type |
| 413 | export 单文件 spool 超限 |
| 429 | 登录限流、session/CSRF 容量、export 饱和；对应 Retry-After |
| 500 | detail raw 非 not-found 错误；export spool/replay/内部一致性 |
| 503 | 认证/授权依赖未配置、SAR API 错、K8s/ClickHouse 不可用、普通查询和 export snapshot 失败 |

示例：非法 cursor 的响应为 400：

```json
{"error":{"message":"invalid cursor"}}
```

无 viewpayload 不是 packets 请求错误；Server 另记 SAR denial metric 并返回脱敏 200。相反，无 viewtraffic 是 403，且不执行 Store 查询。TokenReview API 故障在登录入口也归一为 401，而 SAR API 故障是 503。

## 13.13 并发、客户端行为与资源限制

- SessionStore、SAR cache、CSRF/login map 和 export budget 各有独立 mutex；没有把 Kubernetes/ClickHouse 网络调用放在这些锁内。
- HTTP server 没有全局 WriteTimeout；PCAP 慢客户端的后续硬化见第 14 卷。
- Hub 发布不阻塞慢客户端，queue 以 event 数计，溢出转 gap；普通历史查询不自动推送。
- 浏览器资源轮询为 2 秒，普通 packet snapshot 只取 200 条且没有普通翻页控件；messages 也只取 200。自动耗尽 cursor 仅用于 gap recovery。
- UI messages 只传 Session/generation/protocol/from/to，不继承 workload/pod/IP/port/q；API 本身也不支持这些 message filters。
- 前端不以 auth expires 建独立倒计时，API client 也不全局把 401 转登出；Server 的拒绝才是最终到期执行点。
- `web/src/App.tsx` 对身份、namespace、查询、导出使用 generation/request ticket 防旧 continuation；当前 Session 下拉切换未递增 detailRequest，旧 Session 的 pending detail 仍可能在新 Session 下重填，这是后续正确性修正项。
- 单代和多代 gap 的非空 ranges 都受第 13.10 节大小写不一致影响；虽然单代另有有效顶层字段，非空 ranges 会阻止回退，所以该字段也不能消除缺陷。后续需统一 JSON tags/客户端读取，并增加真实 Server JSON→浏览器的单代和多代 wire-to-recovery 回归（COR-06）。

## 13.14 验证、测试索引与 NOT VERIFIED

| 类别 | 文件与代表场景 | 证据边界 |
| --- | --- | --- |
| Unit/API | `internal/serverapi/auth_handlers_test.go`：登录/cookie/logout/探针、policy CRUD 与 audit | 当前 CI unit/race 覆盖 |
| Unit/API | `policy_validation_test.go`：POST/PUT 在持久化前拒绝 CIDR、协议、16 项、端口、mode、uint32 溢出 | fake client 记录零写入 |
| Unit/API | `packet_handlers_test.go`：默认窗、过滤、cursor、raw 权限、脱敏、membership、batch/gap | httptest 与 Gorilla，不是外部 API 兼容认证 |
| Unit/static | `static_test.go`：嵌入 index、仅非 API GET fallback | 当前 CI 覆盖 |
| ClickHouse integration | `internal/storage/clickhouse/integration_test.go` 的 filters/cursor/canonical/messages/export 九个场景 | CI 真 ClickHouse 25.8 容器 |
| Browser | Vitest 与 `web/e2e/analyzer.spec.ts` 两个 production-Router Playwright 流程 | Vitest ranges 是小写合成 fixture；Playwright 只覆盖无 Ranges 的 legacy gap，K8s/Store/Hub 是 fake；不是 Kind 或真实 compacted-range wire-to-recovery 测试 |
| Kind | `tests/e2e/rollout_test.go` 的 RBAC、HTTPS、CLI、export、outage/recovery | 当前指定三节点 Kind 环境 |
| CI | GitHub Actions run `46926038596`，`3d9b72e`，unit/integration/web/e2e 四 job SUCCESS | 不运行 opt-in 30 分钟 performance/90 秒 overload |

`web/src/api.test.mjs` 仍因把 `PCAPExport` object 当 Blob 调 `arrayBuffer()` 而为 RED，且不在 Vitest/CI include；这是测试 fixture 维护项，不得宣称所有 Web 脚本通过。真实 kernel matrix、Wireshark、其他 CNI/Ingress 与未执行平台组合均 NOT VERIFIED；本卷的 API 测试通过不扩大这些边界。

主要实现索引：`internal/serverapi/router.go`、`auth_handlers.go`、`policy_handlers.go`、`packet_handlers.go`、`websocket.go`、`static.go`；DTO 来源 `internal/traffic/types.go`、`api/kubecap/v1alpha1`；查询来源 `internal/storage/clickhouse/query.go`；生产装配 `cmd/kubecap-server/main.go`。
