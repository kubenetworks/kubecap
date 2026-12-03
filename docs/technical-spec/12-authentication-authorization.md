---
title: 认证、授权与敏感数据边界
date: 2026-12-03
status: 当前实现（as-built）
scope: TokenReview、opaque session、Cookie、SAR、脱敏、Origin/CSRF、登录限流、WebSocket 与 Agent 委托授权
---

# 12. 认证、授权与敏感数据边界

## 12.1 目的、范围与模块边界

本卷描述 Server 如何把 Kubernetes bearer token 换成进程内 opaque session，如何以用户身份执行 SubjectAccessReview（SAR），以及如何在历史查询、实时流和 PCAP 导出之间划分敏感数据权限。产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`，其后的 `3d9b72e` 只调整测试等待条件。本文不把这些行为扩展成永久会话、完整 DLP 或分布式授权保证。

- 完整路由、DTO 和查询参数见[第 13 卷](./13-http-api.md)。
- PCAP 的特殊 GET 安全门、资源预算和审计见[第 14 卷](./14-pcap-export.md)。
- Server/Agent 的固定 URI、证书签发和轮换见[第 15 卷](./15-platform-tls.md)。
- 系统级信任边界与其他组件见[总规范](../technical-spec.md#8-安全威胁模型)。

非目标包括：OIDC 授权码流程、跨 Server 副本共享登录态、每请求 TokenReview、WebSocket 建连后的持续撤权、任意敏感字段识别，以及在 Agent 上执行终端用户 RBAC。当前 Server 固定单副本，不能据此推断多副本 session 或 SAR 缓存一致。

## 12.2 组件、调用方与依赖

| 组件 | 输入 | 输出/副作用 | 关键源码 |
| --- | --- | --- | --- |
| `auth.Authenticator` | bearer token、请求 context | TokenReview；随机 session ID；`Identity` | `internal/auth/authenticator.go` |
| `auth.SessionStore` | `Identity{Username,Groups,Expires}` | 内存 session 记录；过期删除；容量错误 | `internal/auth/sessions.go` |
| `serverapi.Router` 登录/logout | Origin、JSON、Cookie、CSRF、RemoteAddr | 两个 Cookie、CSRF 记录、限流、审计 | `internal/serverapi/auth_handlers.go`、`router.go` |
| `auth.Authorizer` | 登录时身份和完整资源属性 | SAR、allow/deny 缓存 | `internal/auth/authorizer.go` |
| `auth.Redact*` | full protocol message/details | 不修改输入的脱敏副本 | `internal/auth/redact.go` |
| WebSocket handler | session、namespace、SessionID、Origin | 握手、membership 检查、脱敏事件 | `internal/serverapi/websocket.go` |
| Agent mTLS 边界 | 共享 Server client credential | 仅组件身份认证，不做用户 SAR | `internal/agent/rpc/server.go` |

生产装配位于 `cmd/kubecap-server/main.go`：TokenReview 使用 `AuthenticationV1().TokenReviews()`，SAR 使用 `AuthorizationV1().SubjectAccessReviews()`，二者都由 Server ServiceAccount 调用。Server 的 RBAC 允许创建这两类 review；这不代表终端用户自动获得 `pods` 自定义 verb。

## 12.3 登录：TokenReview 到 opaque session

### 12.3.1 请求与执行顺序

唯一登录入口是 `POST /api/v1/auth/token`，不需要已有 session。请求体至多 16 KiB，以 `DisallowUnknownFields` 解码一个 JSON 值并拒绝尾随第二个值；正常对象唯一允许字段为 `token`，代码不强制 `Content-Type: application/json`。Go decoder 会把顶层 `null` 接受为空白 token，不能把这层描述成只接受对象的独立校验。

```text
login(request):
  1. Origin 必须非空且 originAllowed；否则 403，不读 body、不计限流。
  2. Authenticator 未配置则 503。
  3. 用 MaxBytesReader(16 KiB) + DisallowUnknownFields 解码。
  4. 第二次 Decode 必须得到 io.EOF；否则拒绝尾随值。
  5. 通过 allowLogin(RemoteAddr) 消耗固定窗口额度；失败 429。
  6. Authenticator.Login(token)。
  7. 另生成 32 字节随机 CSRF；失败则删除刚建 session，返回 500。
  8. CSRF map 满则删除刚建 session，返回 429；不逐出旧 session。
  9. 写 kubecap_session/kubecap_csrf Cookie 和 200 JSON。
```

非法 JSON、未知字段、body 超限和多个 JSON 值分别返回 400；其中超限消息为 `login body exceeds 16KiB`，多值消息为 `login body must contain one JSON object`，其他解析错误为 `invalid login JSON`。这些错误不计登录次数。合法 JSON 即使 token 为空白也会计次；空白 token 在 Authenticator 内直接失败，不调用 TokenReview。特别是顶层 `null` 会成功解码并消耗登录额度，随后以空白 token 走统一 401 `token authentication failed`，不是 400 `invalid login JSON`。

### 12.3.2 TokenReview 的实际字段与失败归一化

非空 token 被放入 `authentication.k8s.io/v1 TokenReview.spec.token`；`spec.audiences` 不设置。成功必须同时满足：

- Kubernetes Create 调用无错误且 response 非 nil；
- `status.authenticated=true`；
- `status.user.username` 非空。

Server 保存 username 和按 TokenReview 原顺序深拷贝的 groups。TokenReview API 错误、nil、未认证、空 username 和空白 token 对调用方均归一为 401：

```json
{"error":{"message":"token authentication failed"}}
```

该路径增加 `kubecap_tokenreview_denials_total`，并写 `login_failure` audit；identity 和 namespace 实参都是空字符串，不回显 token，也不把 Kubernetes 内部错误返回浏览器。TokenReview 请求继承登录请求的 context，没有独立 login API timeout；生产 HTTP server 也没有整体请求 deadline。

### 12.3.3 会话内容、随机性和响应

Session ID 与 CSRF 各自独立读取 `crypto/rand` 的 32 字节，再用 `base64.RawURLEncoding` 编为 43 字符。session ID 冲突时重新随机；原 bearer token 不进入 `SessionStore`，也不能由 session ID 推导。Go 函数调用期间 token 仍存在于请求/TokenReview 对象中，当前没有显式内存清零机制。

200 响应包含固定到期时间和明文 CSRF，供前端读取并放入后续 header：

```json
{
  "identity": "system:serviceaccount:shop:analyst",
  "groups": ["system:serviceaccounts", "system:serviceaccounts:shop", "system:authenticated"],
  "expires": "2026-12-03T08:00:00Z",
  "csrfToken": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
}
```

每次登录产生新 session 和新 CSRF，即使同一 token 重复登录也不复用。成功登录目前没有结构化 audit 事件。

## 12.4 Cookie、到期与内存状态机

### 12.4.1 Cookie 字段

| 字段 | `kubecap_session` | `kubecap_csrf` |
| --- | --- | --- |
| 值 | 随机 opaque session ID | 随机 CSRF token |
| `Path` | `/` | `/` |
| `HttpOnly` | true | false，前端必须能读 |
| `SameSite` | `Strict` | `Strict` |
| `Secure` | `req.TLS != nil || SECURE_COOKIES=true` | 同左 |
| `Expires` | `Identity.Expires` | 同左 |
| `Max-Age` | 登录时不设置 | 登录时不设置 |

直接 TLS 或可信代理配置任一满足即设置 Secure。代理终止 TLS 时 `req.TLS` 为 nil，因此部署者必须设置 `SECURE_COOKIES=true`；Chart 在启用 Ingress 时自动设置。Cookie 没有 Domain 属性。普通 API 不接受 `Authorization: Bearer` 代替 session cookie。

### 12.4.2 SessionStore 算法与预算

生产调用 `NewSessionStore(8*time.Hour)`。`Put` 的到期规则是：

```text
expires = identity.Expires
if expires 为零:
    lifetime = defaultLifetime；若 <=0 或 >8h，则改为 8h
    expires = now + lifetime
expires = min(expires, now+8h)
若 expires <= now，则拒绝 identity already expired
```

默认容量为全局 4096、每 username 128。每次 Put/Get 都先 lazy sweep 全部 `expires<=now` 的记录。Put 在生成随机值之前检查容量，并在持锁插入前再次 sweep 和检查容量，关闭并发容量竞争；per-user 计数通过遍历 map 完成，不是 O(1) 计数器。达到容量返回 `ErrSessionCapacity`，登录映射为 429、`Retry-After: 60`。已有 session 不因新登录被 LRU 逐出。

`Get` 返回 Identity 和 groups 的独立副本，避免调用者修改缓存身份。`Delete` 只按 session ID 删除。没有后台 sweeper，也没有持久化；Server 重启使全部 session 立即失效。固定到期不采用 bearer token 自身 expiry，token 后续过期或撤销不会主动删除已建 session。

### 12.4.3 Logout 与清理所有权

`POST /api/v1/logout` 先经有效 session 认证，再要求显式允许 Origin 和有效 CSRF；不做 SAR。成功时只删除当前 session/CSRF，不影响同用户其他 session，返回 204，并清除两个 Cookie：

- 值为空、`Path=/`、`MaxAge=-1`、`Expires=time.Unix(1,0)`；
- Secure/SameSite 与当前部署一致；
- session 删除 Cookie 为 HttpOnly，CSRF 删除 Cookie 非 HttpOnly。

浏览器拥有 Cookie，Server 拥有 session/CSRF map。前端 logout 先使本地授权代次失效再发请求，因此请求失败也保持本地登出；这不能替代 Server 端删除，失败时旧 Cookie/session 在其他客户端上下文仍可能有效至到期。

## 12.5 登录固定窗口限流

| 项 | 当前值与算法 |
| --- | --- |
| peer 额度 | 默认 10 次/分钟，可由 `LOGIN_PER_PEER_PER_MINUTE` 正整数覆盖 |
| 全局额度 | 默认 100 次/分钟，可由 `LOGIN_GLOBAL_PER_MINUTE` 正整数覆盖 |
| 窗口 | 从首次计入请求起 60 秒；不是滑动窗口，也不按Retry-After动态计算剩余秒数 |
| peer 身份 | `RemoteAddr` 经 `net.SplitHostPort` 去端口；失败则保留原字符串，空值为 `unknown` |
| 地址预算 | 最多 1024 个新 peer key；过期项在下一次登录清扫 |
| 拒绝 | TokenReview 前 429，`Retry-After: 60`，消息 `too many login attempts; retry later` |

`loginMu` 同时保护 peer map 和全局计数。每次允许请求同时增加 peer 与 global count；窗口到期后重置为当前时间。peer/global 任一达到额度，或新 peer 使 map 超界，都拒绝且不计一次新尝试。0/负数环境覆盖不能禁用限流：生产入口直接拒绝配置；直接构造 Router 时非正值回默认值。

代码不读取 `X-Forwarded-For`。Ingress 后多个真实客户端可能共享代理地址额度；反之，多个代理地址可形成独立 peer。没有分布式限流，单副本是当前边界。

## 12.6 Origin、CSRF 与 export GET 例外

### 12.6.1 Origin 判定

请求中的 Origin 必须能被 `url.Parse` 解析，且 scheme/host 非空，path/query/fragment/userinfo 均为空。比较时 scheme 和 host 转小写，host 保留实际端口。

允许来源按以下顺序计算：

1. 遍历 `ALLOWED_ORIGINS`（生产按逗号分隔并 trim），将候选的 scheme/host 小写后与请求比较；当前候选解析只要求 scheme/host 非空，没有像请求 Origin 那样额外拒绝候选中的 path/query。
2. 若未命中，允许请求同源：scheme 仅由 `req.TLS` 决定为 `http`/`https`，host 使用 `req.Host`。

代码不读 `Forwarded` 或 `X-Forwarded-Proto`。登录、logout、全部 policy 写和 WebSocket 都要求显式 Origin；普通 packets/messages/sessions/policies/workloads GET 不要求 Origin/CSRF。没有通用 CORS 成功 header 或 OPTIONS 路由。

### 12.6.2 CSRF 双重校验

```text
requireCSRF:
  cookie = kubecap_csrf；header = X-CSRF-Token
  若缺任一，或二者常量时间比较不等：403 "CSRF token is required"
  对当前 sessionID 查服务端 csrf record（先 lazy sweep 过期项）
  若不存在，或 record.token 与 header 常量时间比较不等：
      403 "CSRF token is invalid"
```

因此 cookie 自身、header 自身或 cookie/header 相同但不是当前 session 记录都不足以通过。CSRF map 全局上限 4096，没有 per-user 分项；过期清理由登录和校验触发。容量满时登录回滚新 session，不影响旧记录。

### 12.6.3 为什么 export GET 是例外

浏览器下载 GET 常不带 Origin。`GET /api/v1/export.pcap` 仍要求 CSRF，并按两种互斥路径检查：

- **有 Origin**：走普通 mutation 的 allowed-origin + CSRF；跨站 Origin 不能借合法 Referer 绕过。
- **无 Origin**：必须同时有 `Sec-Fetch-Site: same-origin`，以及可解析、有 scheme/host、无 userinfo 的 Referer；由 Referer 构造的 `scheme://host` 必须 allowed，再查 CSRF。

Referer 的 path/query 不进入 origin 比较。缺少 Cookie/header 的 CSRF 与来源错误均为 403。该例外只适用于 PCAP，不扩展到其他 GET。

## 12.7 完整 SAR 矩阵

### 12.7.1 Review 属性与判定

自定义权限全部是 namespaced core group `""`、resource `pods` 的 `capture`、`viewtraffic`、`viewpayload`，没有 resourceName、subresource 或 non-resource URL。SAR 使用登录时保存的 username 和完整有序 groups。

只有 `status.allowed && !status.denied` 才允许；`Allowed=true,Denied=true` 仍拒绝。nil response/API error 都 fail closed。`AllowedResource` 对空 username、namespace、resource 或 verb 直接返回 false 而不调用 SAR。

| API/操作 | 按代码顺序的检查 | 无权限/失败的可见结果 |
| --- | --- | --- |
| `GET /workloads` | core `pods/viewtraffic`；apps `deployments/get`；`deployments/list`；`statefulsets/get`；`statefulsets/list` | 任一失败即停止，不做 backend workload List |
| `GET /policies` | core `pods/viewtraffic` | 403 或 SAR API 故障 503 |
| `GET /sessions` | core `pods/viewtraffic` | 同上 |
| `POST /policies` | core `pods/capture` | 同上；不是对 `capturepolicies` CRD 做 SAR |
| `PUT /policies/{name}` | core `pods/capture` | 同上 |
| `DELETE /policies/{name}` | core `pods/capture` | 同上 |
| `GET /packets` | 必须 `pods/viewtraffic`，再查 `pods/viewpayload` | 无 viewtraffic 拒绝；无 viewpayload 仍 200 但脱敏 |
| `GET /packets/{id}` | 同 packets | 有 viewpayload 才读取 raw |
| `GET /protocol-messages` | 同 packets | 无 viewpayload 仍返回脱敏消息 |
| `GET /export.pcap` | 仅 `pods/viewpayload` | 拒绝；不额外要求 viewtraffic，不做 metadata-only 降级 |
| `GET /live` | 仅 `pods/viewtraffic` | 不检查 viewpayload；所有事件始终脱敏 |
| login/logout/health/ready/metrics/static | 无 SAR | 分别由登录、session、公开探针、独立 admin listener 或静态边界控制 |

`viewpayload` 不隐含 `viewtraffic`。因此 payload 用户若无 viewtraffic，可导出但仍不能列 packets/messages；live 用户即使有 viewpayload 也只能看到脱敏事件。

### 12.7.2 SAR 缓存键、并发和撤权窗口

缓存 TTL 为 30 秒，allow 和 deny 都缓存，API error 不缓存。键包含：

```text
user +
按原顺序的 groups（每组 8-byte big-endian 长度 + 原始字节）+
namespace + group + resource + verb
```

长度编码避免 `groups=["a\x00b"]` 与 `groups=["a","b"]` 之类拼接碰撞；group 顺序不同会产生不同键。容量为全局 4096、每 user 512。每次调用先 sweep 过期项；容量满时不缓存新 key，但仍返回本次真实 SAR 结果。更新已有 key 不受 per-user/global 满额阻止。

`mu` 只保护 map，不包住 Kubernetes API 调用；没有 singleflight，相同 key 的并发 miss 可发出多个 SAR，最后写入者覆盖。RBAC 授权和撤权都可能受旧缓存影响约 30 秒；WebSocket 建连后还另有下述持续窗口。

Router 将明确拒绝映射为 403 `namespace access denied`，SAR API/nil response 为 503 `authorization check unavailable`，Authorizer 未配置为 503 `authorization unavailable`。明确拒绝和 API 错误都增加 `kubecap_sar_denials_total`；无 viewpayload 的脱敏降级也增加该计数，所以它不是“请求全部失败”的计数。

## 12.8 脱敏算法与失败关闭

### 12.8.1 调用位置与数据所有权

Ingester 可将 full target、headers、body 和 raw 写入 ClickHouse；授权边界在 API 序列化前，不依赖数据库中预先只存脱敏内容。packet list/detail、message list 和 live packet 都清 transient `ApplicationPayload`；无 viewpayload 时不输出 `rawBase64`。live 无论权限都调用 `makePacketDTO(..., false)`。

`RedactMessage` 返回独立消息：顶层 target 另行脱敏，details JSON 重建，`packetSequences` 深拷贝。原 full message、原 details 字符串和原序列不被修改。

### 12.8.2 精确递归伪代码

```text
redactDetailsJSON(encoded):
  若 encoded == ""，返回 ""
  decoder.UseNumber()
  Decode 根值失败 -> "{}"
  再 Decode 的结果不是 io.EOF（包括 trailing JSON/垃圾）-> "{}"
  根不是 JSON object -> "{}"
  value = redactJSONValue(root)
  Marshal 失败 -> "{}"
  返回新 JSON

redactJSONValue(value):
  object:
    逐 key（大小写不敏感）:
      body/payload/raw/raw_packet/rawpacket/summary -> 删除
      target -> 字符串则 RedactTarget；非字符串则删除
      headers/trailers -> 非 object 变 {}；object 内删除敏感 header，
                         其余值继续递归
      其他 -> 对子值继续递归
  array: 逐项继续递归
  其他 scalar: 保留
```

`json.Number` 保留大整数文本，例如最大 uint64 flow ID 不经 float64 丢精度。空 details 在 DTO 转换时最终呈现为空 object `{}`。合法 JSON 后有纯 whitespace 是允许的；有第二个值或垃圾则整个 details 变 `{}`。

### 12.8.3 Target 与 headers

`RedactTarget` 使用 `url.Parse`，然后清 `User`、`RawQuery`、`ForceQuery`、`Fragment`、`RawFragment`，保留 path/scheme/host 等其余 URL 部分。解析失败或结果为空返回 `/`。具体行为包括：

| 输入 | 输出 |
| --- | --- |
| `/search?token=secret#fragment` | `/search` |
| `https://alice:secret@example.com/private?token=secret` | `https://example.com/private` |
| `//bob:secret@example.com/path` | `//example.com/path` |
| `?token=secret` | `/` |
| `*` | `*` |
| `https://alice:secret@` | `https:`，当前 Go URL 序列化边界，不泄露 userinfo |
| malformed network userinfo | `/` |

敏感 headers/trailers 名称大小写不敏感：`Authorization`、`Proxy-Authorization`、`Cookie`、`Set-Cookie`、`X-API-Key`、`API-Key`、`X-Auth-Token`、`X-Access-Token`、`X-CSRF-Token`。其余值原样保留并继续递归。

顶层 message 的 method、HTTP status、DNS query/type/response、latency 和 packetSequences 保留；顶层 target 脱敏。packet 顶层 `Summary` 按存储的基础安全 summary 输出，递归算法删除的是 details 内的 `summary` key。当前不是通用内容识别器：path、host、DNS metadata 或自定义非敏感名单 header 中若含秘密，不会因语义“看似凭据”而自动删除。

有 viewpayload 的历史 packet/message 不脱敏，detail 可用 standard base64 返回 raw。raw 不存在/TTL 过期仍返回 metadata；其他 raw 错误为通用 500，避免泄露存储内部信息。

## 12.9 WebSocket 认证时序与资源边界

`GET /api/v1/live?namespace=NS&session=ID` 在升级前按顺序执行：

1. `authenticate` 中间件验证当前 session；
2. session 参数非空，否则 400；
3. 显式 Origin 非空且 allowed，否则 403；不要求 CSRF；
4. `pods/viewtraffic` SAR；
5. List 该 namespace 全部 CaptureSession，任一 `status.sessionID` 等于查询值即通过；不限制 phase；
6. Hub 必须存在，否则 503；
7. Gorilla upgrader 的 `CheckOrigin` 再执行同一 originAllowed；
8. 升级后 Subscribe，随后设置读写期限并进入事件循环。

membership、session 和 SAR **只在握手时**检查。8 小时 session 到期、token 撤销或 RBAC 改动不会由该 handler 周期复核，已建连接可继续至网络关闭。服务端不支持客户端命令；`NextReader` 只用于发现断开。

资源参数为：read/write buffer 各 4096、read limit 1024、初始/pong read deadline 60 秒、ping 50 秒、每次 write deadline 10 秒。生产每客户端 queue 默认 256 events、Hub 上限 10000 clients。达到 Hub 上限时 Subscribe 返回已关闭 channel，已经升级的连接随后结束，不是升级前 429。

单包和每批最多 64 包的 batch 都使用脱敏 DTO。queue 溢出由 Hub 压缩成 gap；gap 本身不含 payload。Agent 断连并不自动制造 Hub gap，恢复语义由前端重连后的 HTTP reconciliation 完成。

## 12.10 Delegated Agent credential 边界与威胁模型

### 12.10.1 唯一策略执行点

Agent 仅通过 mTLS 验证调用者链、ClientAuth 和精确 URI `spiffe://kubecap/server`。它不执行 TokenReview/SAR，不接收可信终端用户身份，也不把用户、namespace 或 CapturePolicy 与 RPC 中的 `pod_uid/container_id` 做授权关联。

因此 Server 是唯一用户授权策略执行点：在生成 Agent 请求之前，Controller 必须已经依据 Server 管理的 Policy/Session/Pod 身份工作。不能将 Agent 的固定 URI 认证误写为“Agent 验证了用户对该 Pod 有权限”。

### 12.10.2 共享 client credential 泄露的影响

所有 Server 调用共用同一 client certificate/key。该 credential 一旦泄露，持有者在网络可达且请求结构有效时可冒用 Server 调用 Agent；影响范围不受原用户 namespace 限制，而由 Agent 所在节点、主机权限和目标定位能力决定，可能跨所有目标 namespace 采集。

Chart 通过 `automountServiceAccountToken=false` 使 Agent 不持有自动挂载的 Kubernetes SA token。Agent 使用 root、hostPID、hostNetwork 和显式 capabilities，泄露后的后果因此远大于普通网络服务。NetworkPolicy 是辅助边界；部分 CNI 不执行 hostNetwork Pod policy，mTLS 与 Secret 保护必须保留。

| 威胁 | 当前控制 | 明确剩余边界 |
| --- | --- | --- |
| 伪造 Server/Agent | CA 链、固定 URI、EKU、TLS>=1.2 | URI 是共享组件身份，不是每 Pod/每用户身份 |
| Server SA confused deputy | 用户身份 SAR，namespace 下推查询，fail closed | SAR 缓存 30 秒，WS 不持续复核 |
| bearer/session 窃取 | 不持久化 bearer、HttpOnly、Strict、Secure 配置 | 8h session 不跟随 token 撤销；XSS 可读取 CSRF 并以用户发请求 |
| CSRF/跨站导出 | Origin、双 CSRF、SameSite、fetch metadata | 依赖浏览器信号和正确代理配置 |
| 内容泄露 | viewtraffic/viewpayload 分离、递归脱敏 | 固定名单而非通用 DLP；payload 权限本身高度敏感 |
| 横向调用 Agent | mTLS、NetworkPolicy、无 Agent SA token | client key 泄露是跨 namespace 风险 |

## 12.11 可观测性、状态与端到端示例

审计是 stderr slog JSON，`msg="kubecap audit"`。本模块相关事件只有 `login_failure`；成功 login/logout、普通读取和 SAR 拒绝没有结构化 audit。成功策略变更和完整 PCAP 下载分别由对应模块写 `policy_change`/`export`，字段不包含 token、Cookie、header、raw bytes 或后端错误。

登录/读取/mutation 的真实顺序示例：

```text
浏览器                         Server                         Kubernetes
  | POST /auth/token             |                               |
  | Origin + {"token":"example-token"} | TokenReview              |
  |                             |------------------------------>|
  | 200 + 2 Cookie + csrfToken   |<------------------------------|
  | GET /packets?namespace=shop |                               |
  | kubecap_session             | SAR(viewtraffic), SAR(viewpayload)
  |                             |------------------------------>|
  | 200 redacted/full DTO        |                               |
  | POST /policies?namespace=shop                               |
  | session + CSRF + Origin      | SAR(capture)                  |
  |                             |------------------------------>|
  | 201 CapturePolicy            | Create CapturePolicy          |
```

若用户只有 viewtraffic，packet/message 为脱敏 200，export 为 403，live 可连接但仍脱敏；若只有 viewpayload，export 可通过，packets 仍因缺 viewtraffic 为 403。

## 12.12 测试证据与明确限制

| 层级 | 文件/场景 | 当前证据边界 |
| --- | --- | --- |
| Unit：登录/session | `internal/auth/authenticator_test.go`：不保存 token、无效 token、到期、全局/每用户容量、lazy sweep、深拷贝、错误不含 token | 当前 CI unit/race 路径覆盖 |
| Unit：SAR | `internal/auth/authorizer_test.go`：完整属性、groups 无碰撞编码、30 秒、容量、fail closed、Denied 优先 | 同上；不模拟真实 RBAC 控制器延迟 |
| Unit：脱敏 | `internal/auth/redact_test.go`：query/fragment/userinfo、空 host、敏感 headers、嵌套 details、大整数、malformed fail closed | 同上；不等于任意秘密识别验证 |
| API/integration | `internal/serverapi/auth_handlers_test.go`、`packet_handlers_test.go`：Origin/CSRF、Secure cookie、logout 隔离、限流、SAR 顺序、raw 权限、WS membership/脱敏 | Go fake K8s 与 httptest/Gorilla 路径 |
| Kind | `tests/e2e/rollout_test.go` 的 RBAC、HTTPS Ingress、localhost forwarding、payload denial | 当前指定 Kind 环境通过 |
| CI | GitHub Actions run `46926038596` 在 `3d9b72e` 的 unit、integration、web、Kind 四 job SUCCESS | 不运行 30 分钟 performance/overload，不扩大支持矩阵 |

当前限制必须保留：

1. bearer 过期/撤销与 opaque session 生命周期分离，最长约 8 小时；Server 重启则全部失效。
2. SAR allow/deny 缓存 30 秒；WebSocket 握手后不重新认证或 SAR。
3. 登录 peer 不感知 forwarded client IP，代理后可能共享额度。
4. 过期 session/CSRF/SAR/peer 状态都是 lazy sweep，无后台精确到期清理。
5. 脱敏只覆盖列出的 key 和 URL 字段，不是通用敏感信息扫描。
6. Agent client credential 是共享跨 namespace 高权限身份，不能按终端用户撤销单个 RPC。
7. 可选 `web/src/api.test.mjs` 仍为 RED fixture，且不在 Vitest/CI 中；不能用其他 Web 测试通过宣称它通过。
