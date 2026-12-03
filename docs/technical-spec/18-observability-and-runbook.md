---
title: 可观测性与运行手册当前实现
date: 2026-12-03
status: 当前实现（as-built）
scope: Prometheus、审计、日志、readiness、损失解释、故障诊断与安全证据
source_baseline: f8d7130aa06992aaac88fc354b26e165d039bf8f
---

# 18. 可观测性与运行手册

## 18.1 目的、范围与模块边界

本分册给出当前可用于运维的信号及其不能证明的事项，并提供 capture、Agent、ClickHouse、认证、Ingress、导出和 TLS 的实际排查路径。它不把“声明了 collector”当作“生产事件已接线”，也不把一次 Kind 运行扩大为内核支持矩阵。

非目标：提供 metrics Service/Monitor、持久 audit 管道、分布式 tracing、完整流量内容日志、自动修复主机 TC、生产 ClickHouse 运维平台或告警规则包。部署配置见[CLI 与部署](17-cli-and-deployment.md)，浏览器状态见[Web 分册](16-web-analyzer.md)，性能验收原文见[验证分册](19-verification-and-acceptance.md)。

| 输入 | 处理 owner | 输出/调用方 |
| --- | --- | --- |
| Agent packet/Stats delta | Controller Agent client | `packets_received_total`、`packets_dropped_total` |
| Ingester queue/batch/loss | Ingester | ingest、written、queue、reassembly 指标 |
| ClickHouse writePart | Store | accepted/calls/attempts 指标 |
| Hub/WebSocket | Hub 与 Router | queue/gap 指标 |
| TokenReview/SAR | Auth handlers/Authorizer 调用点 | denial counters、有限 audit |
| K8s List + ClickHouse Ping | Server Router | `/readyz` JSON |
| 进程与证书 worker | Server/Agent main | stderr 日志、信号驱动关闭 |

## 18.2 Metrics 端点、安全与生命周期

生产使用独立 `prometheus.Registry`，应用 Router 不注册 `/metrics`。唯一端点是 admin listener 的 `GET /metrics`，默认 `POD_IP:9090`，Prometheus text，明文且无应用认证；`POD_IP` 必须有效，IPv6 由 `net.JoinHostPort` 加方括号。admin ReadHeaderTimeout=5s，controller-runtime 自带 metrics/probes 均关闭。

Chart 不创建 metrics Service、ServiceMonitor 或 PodMonitor。NetworkPolicy 默认同 namespace 任意 Pod 可访问 admin，故同 namespace 是必须保护的 scrape 域；不能把 admin 暴露公网，也不能把 8080 的 session 认证误认为覆盖 9090。应用和 admin 在 Server 共享 10 秒 shutdown 中并行 Shutdown，之后等待 workers 再关 Store。

标签刻意不含 identity、bearer token、payload、request headers 或原始错误。Session label 只接受 UUID，否则归一为 `unknown`；这是基数控制，也意味着非法/空 ID 会聚合。

## 18.3 全部应用指标及真实接线

| 完整名称 | 类型/labels | 生产语义与限制 |
| --- | --- | --- |
| `kubecap_active_captures` | gauge `{kind,mode}` | **声明但生产未接线**。allowlist kind=Deployment/StatefulSet/other，mode=ebpf/libpcap/auto/other；无非测试 SetActiveCaptures 调用、无预置序列，缺失不是零。 |
| `kubecap_packets_received_total` | counter `{mode}` | Controller 每实际写入 packets channel 一包加一。mode 来自请求的 auto/ebpf/libpcap，不是首 Info 的实际 mode；非法为 other。仅预置 ebpf=0。 |
| `kubecap_packets_written_total` | counter，无 labels | Ingester 的整个 WriteBatch 调用成功后按 packet 数增加；不是三表事务或唯一行证明。 |
| `kubecap_packets_dropped_total` | counter `{reason}` | allowlist 为 rate/ring_buffer/queue/write/abandoned/other；当前生产调用来自 Agent Stats 增量，预置 rate/ring_buffer/queue=0。rate_packet/rate_byte 被折叠为 other，不出现独立 label。 |
| `kubecap_ingest_received_total` | counter | input pump 实际观察到的包，包括后续 queue/write/abandoned loss；独立于 Agent counter。 |
| `kubecap_ingest_dropped_total` | counter `{reason}` | queue/write/abandoned/other；writer 失败与 parent 已取消的 abandoned 分流。 |
| `kubecap_ingest_queue_depth` | gauge `{session}` | 每 Session queue 的采样 `len`，enqueue/dequeue 后更新，Session 开始/结束置 0；不是每时刻峰值历史。 |
| `kubecap_clickhouse_batch_size` | histogram | **声明但生产未接线**。 buckets=1/10/100/500/1000/5000/10000；没有生产 ObserveClickHouseBatch 调用，不能据此判断实际批量。 |
| `kubecap_clickhouse_write_latency_seconds` | histogram | **声明但生产未接线**。Prometheus default buckets；与上一项共用未调用方法，不能判断写延迟。 |
| `kubecap_agent_reconnects_total` | counter `{reason}` | **声明但生产未接线**。允许 stream-error/closed/timeout/configuration/other；无预置 label，缺失不是零重连。 |
| `kubecap_agent_fallback_total` | counter `{reason}` | **声明但生产未接线**。允许 btf/kernel/permission/unavailable/unsupported/other；缺失不是零 fallback。 |
| `kubecap_tcpdump_exits_total` | counter `{reason}` | **声明但生产未接线**。允许 unexpected/timeout/permission/other；缺失不是零退出。 |
| `kubecap_reassembly_memory_bytes` | gauge | Server-global 共享逻辑 reservation ledger，不是 Go heap/RSS；reserve/release 路径更新。 |
| `kubecap_reassembly_limits_total` | counter `{resource}` | connections/memory/flow/other；记录应用重组预算/连接限制事件，不等于基础 packet 丢失。 |
| `kubecap_websocket_client_queue` | gauge `{session}` | 同 Session 所有 subscriber 当前 queued **events** 之和，不是 packet 数；由 Hub callback 和 WebSocket 路径更新。 |
| `kubecap_websocket_gaps_total` | counter `{session}` | 每个 Gap **成功写入对应 WebSocket 后**加一；不是 Hub compaction 计数。写出前失败或断连不计，SetWebSocketQueue 同时初始化该 Session 的零 baseline。 |
| `kubecap_tokenreview_denials_total` | counter | 到达 Authenticator 的登录失败/未认证等；Origin/JSON/rate/capacity 更早失败不能都用此值解释。无身份 labels。 |
| `kubecap_sar_denials_total` | counter | SAR 明确拒绝或 API error；API error 也计入。无 user/namespace/resource labels。 |

单测手工调用 SetActiveCaptures、AgentReconnect、AgentFallback、TCPDumpExit、ObserveClickHouseBatch，只证明渲染、label allowlist 和 bucket，不证明生产 wiring。当前 CI 成功也没有消除该缺口。

## 18.4 ClickHouse 指标与重试语义

| 完整名称 | labels | 精确定义 |
| --- | --- | --- |
| `kubecap_clickhouse_accepted_records_total` | `{table}` | 某表一次逻辑 writePart 最终成功后，加本次输入行数；重复写/重试成功仍重复计数，不等于 canonical unique rows。 |
| `kubecap_clickhouse_write_calls_total` | `{table}` | 非空表批的逻辑调用数；空部分完全跳过。 |
| `kubecap_clickhouse_write_attempts_total` | `{table,result}` | 每次真实 attempt，result=success/failure；含重试。 |

初始化只预置 packets 的 accepted/calls=0 和 attempts success/failure=0；其他 table 在实际使用时出现。对同一表和同一观察区间，在每次 call 至少一 attempt 的前提下，`attempts-calls` 是额外重试次数；不能用 attempts 代替成功写入行数。

每表最多首次+4 retry，backoff 25/50/100/200ms。只重试白名单网络/EOF/ClickHouse 暂时异常；context 与永久 SQL 错误不重试。写顺序 packets→packet_payloads→protocol_messages，无跨表事务。因此 outage 中失败批计 write/abandoned loss，即使前序表已有部分行；恢复读取依赖 canonicalization，而非 merge 及时性。

## 18.5 Audit、普通日志与敏感边界

生产 AuditLogger 是 stderr 的 slog JSON，每行另有 `time/level/msg`，`msg="kubecap audit"`。

| event | 字段 | 写入条件 |
| --- | --- | --- |
| `login_failure` | event,identity,namespace | 一般 token 认证失败；当前调用把 identity/namespace 都传空字符串。 |
| `policy_change` | event,identity,namespace,policy,operation | 仅成功 create/update/delete。 |
| `export` | event,identity,namespace,session,missing_packets,truncated | 仅完整 PCAP 复制成功后；spool 或中途 copy 失败不写成功事件。 |

没有成功 login/logout、普通读取或 SAR 拒绝的结构化 audit。audit 不写 error、headers、token、raw bytes 或 payload；nil writer 为 discard，生产明确使用 stderr。SAR 拒绝只有 counter 和普通 403/503，不构成完整安全审计。

普通 Server/Agent 启动、listener、shutdown、Serve、TCP/TC/engine 错误使用 Go `log` 文本；证书后台 refresh 失败只记录并等下一小时，不直接退出。普通日志和 audit 共用 stderr 但没有统一持久化/采集器。日志仍可能含 namespace、对象名、接口或用户配置错误，分享前应审查；不得附私钥、token、PCAP payload。

## 18.6 Health、readiness 与启动/终止状态

| 信号 | 当前合同 | 不能证明 |
| --- | --- | --- |
| `GET /healthz` | 无认证，200 `{"status":"ok"}` | K8s、ClickHouse、Agent、TC 或业务流量可用。 |
| `GET /readyz` | 无认证，共享 3s context，依次 K8s List CaptureSession Limit=1、ClickHouse Ping | Agent capture 已 Running、某 Session 无损失或内核矩阵通过。 |
| ready 成功 | 200 `{"status":"ready","kubernetes":true,"clickhouse":true}` | 端到端无丢包。 |
| ready 失败 | 503 `{"status":"unavailable","kubernetes":bool,"clickhouse":bool}` | 失败 root cause；缺依赖 fail closed。 |
| Agent probe | TCP socket readiness/liveness | mTLS 握手、GetInfo、目标 netns、BPF 或 tcpdump ready。 |

Server 启动失败 owner 是 main：TLS Ensure 10s、挂载等待 10s、migration 30s；失败用有界 Store.Close。正常运行由 app/admin/manager 任一返回或 signal 触发 cancel；共享 10s 并行 HTTP shutdown，等 controller final flush，最后关 Store。Agent 共享 10s 先 GracefulStop，再剩余预算 Close eBPF。超时是终止错误，不应记成干净完成。

## 18.7 损失与性能指标的解释规则

### 计数器不是同一观测点

- Agent `Sent` 只表示成功写引擎输出 channel；`packets_received_total` 是 Controller 实际接包；`ingest_received_total` 是 pump 接包；Written 是整批逻辑确认。四者不可互换。
- eBPF Received 是内核过滤/限速并成功读至用户态且 UUID/generation 匹配的记录；libpcap Received 包含全部已解码 PCAP 包，包括之后限速丢弃。
- libpcap 把 tcpdump `packets dropped by kernel` 复用为 ring_buffer；它不是 eBPF ring 对象。
- Session Received/Written/Dropped 是跨代定期投影，Agent Received 的 max 规则可使 `Received != Written+Dropped`；transportLossUnknown 是独立粘滞位。
- Gap envelope 是 inclusive min/max，不表示区间内每个整数都曾捕获；rate/queue 本身会留下 sequence 洞。

### 正常负载与过载

Acceptance 的 offered/captured/persisted pps 分别来自 Session Received delta、Agent RPC received delta、ingest Written delta 除以相同 actual live collection duration。live p95 是同一 Kind Linux VM 内 WebSocket receipt 减 capture timestamp，不是 ClickHouse write latency。正常门要求 live samples=persisted delta、recorder 和每 Session WebSocket gap delta=0、future-dated/read errors=0、internal queue drops=0、计数精确对账；准确计数的非 queue kernel/reader loss不另加 total=0。

Overload 必须实际产生 drops、outage 新 drop/write failure、write attempts>calls，并在恢复后每 Session Written 增长且 API 可见。captured 必须>0且不高于 offered 的 101%；queue 不得超真实容量。**Overload 没有 live recorder**，JSON 的 live 零值不是 live-overload 证明。最终实测数值见[验证分册](19-verification-and-acceptance.md)。

2GiB 性能 RSS gate 不是 Chart 默认 Server 1Gi limit，也不是 512MiB 逻辑重组 ledger；三者不可混用。

## 18.8 排查：没有 Session、没有包或过滤异常

1. `kubectl -n <ns> describe capturepolicy <name>` 查 Conflict；同 workload 只有最老未删除 Policy 采集。
2. `kubectl -n <ns> get capturesessions -o yaml` 查 Ready、phase/reason、Pod identity、agentName、generation、实际 captureMode/fallbackReason。
3. 确认 Pod 已调度、未删除、非 hostNetwork，有 Running 普通容器及完整 qualified 64-hex ContainerID；init container 不作为目标。
4. 确认同节点 Agent Running/Ready、有 PodIP、labels 匹配；TCP Ready 不是 capture ready。
5. 检查目标确有流量，协议/CIDR/端口、raw BPF、接口和双 rate 是否符合预期；空/零 rate 使用有限默认，不是 unlimited。
6. libpcap 早 Info 可令 Running 先于 tcpdump/BPF 真正启动；继续看后续 AgentStreamFailed 和 stderr。
7. raw TTL 默认 24h、metadata 默认 168h；rawBase64 缺失不表示 metadata 不存在。
8. eBPF 结构化过滤不解 VLAN、IPv4 分片、IPv6 扩展头；CIDR family 还有已知跨族正确性缺口，不能靠 filter 结果反推支持。

正常路径 owner 是 Controller；无容器/Agent 外层 2s requeue，已建 run 内走 250ms..5s jitter reconnect。Completed/Failed 配置终态不会盲目重启；配置 hash 改变可解除配置类 Failed，Completed 永不重启。

## 18.9 排查：Agent、eBPF 与替换恢复

1. 查 Agent 日志、`/sys/kernel/btf/vmlinux`、GOARCH 对象、hostPID/hostNetwork、capabilities 和逐节点 seccomp 文件。
2. GetInfo 的 EBPF 只等于 BTF 可 stat，libpcap 只查 tcpdump/nsenter/ip 存在；继续检查 memlock、verifier、ring、TC、netns、接口和实际权限。
3. 检查固定 URI mTLS：`spiffe://kubecap/server` client、`spiffe://kubecap/agent` server、CA/EKU；动态 Pod IP 不是证书身份。
4. 查 Server/Agent 链接版本 major；AgentIncompatible 在 Capture 前发生，不要通过 KUBECAP_VERSION env 重标。
5. 检查完整容器 ID/cgroup 匹配、宿主 veth ownership；不同 Session 不能共享同一 eBPF host ifindex。
6. auto 只在首事件前 CapabilityError 回退；显式 ebpf、已发事件、普通错误或 late ring/detach/clock 不回退。
7. sticky detach/rollback terminal 会影响后续 eBPF；收集日志与 `tc filter show` 诊断，不要删除任意外部 qdisc/filter，必要时受控替换 Agent。
8. Agent 替换后检查新 Ready Agent、generation 推进和 TCP 恢复；断流无 backfill，transportLossUnknown 一旦置位不清零。

Agent 的 delegated authorization 只认证共享 Server credential，不识别最终用户/namespace。该 client credential 泄露可冒用 Server 跨目标 namespace 调用 Agent；Secret、NetworkPolicy 和 Server 防护属于同一跨 namespace 边界。

## 18.10 排查：ClickHouse 不可用与恢复

1. 访问 `/readyz`，分别看 kubernetes/clickhouse bool；查 DSN/credentials、native port、DNS、NetworkPolicy、数据库日志和磁盘。
2. 查 `write_attempts_total{result="failure"}`、calls/attempts、Session Written/Dropped、ingest queue；两个 ClickHouse histograms 未接线，不可用于实际批量/延迟判断。
3. outage 中预期当前批、queue 和 input drain 形成 write loss；失败批不 publish。不要把 accepted_records 当唯一行数。
4. 恢复后等待 readiness、新批 Written 增长和 API 查询可见；检查 outage 新增 drops，而不是只看 phase 或 generation。
5. 三表可能部分写入；不要以 raw/messages 单表行数判断整批原子性，也不要假设断流有 backfill。
6. demo 查单副本 StatefulSet/PVC；生产外部 ClickHouse 的容量、认证、备份和升级由数据库管理员负责。

写失败由 Ingester 取消 producer 并核算；Controller 以新 generation 重连；数据库恢复 owner 是 ClickHouse 管理员。Server 不删除部分行。

## 18.11 排查：登录、SAR、cookie 与授权

| 症状 | 检查与解释 |
| --- | --- |
| 登录 403 | 必须有明确允许 Origin；scheme/host/实际端口精确匹配，Origin 不得带 path/query/fragment/userinfo。 |
| 登录 401 | TokenReview API 错误、未认证、空 username、空白 token 都统一为 `token authentication failed`；401 不总是“token 字符串错误”。 |
| 登录 429 | peer/global 固定窗口或 session/CSRF 容量；按 Retry-After=60。peer 是 RemoteAddr，不信 X-Forwarded-For，Ingress 后可能共享。 |
| 后续 401 | opaque session 缺失、8h 到期或 Server 重启；普通 API 不接受 Authorization bearer 替代。 |
| mutation 403 | 查 CSRF cookie+header+服务端记录和 Origin；viewtraffic/capture 权限另查 SAR。 |
| 数据 403/503 | 403 为明确 SAR 拒绝，503 为 Authorizer 缺失或 SAR API 错误；allow/deny 缓存 30s，API error 不缓存。 |
| raw/export 被拒 | viewpayload 独立且不隐含 viewtraffic；export 只查 viewpayload，live 只查 viewtraffic且永远脱敏。 |

TokenReview 只在登录执行；短 token 提前过期/吊销后 session 仍可到固定 8h。WebSocket 握手后不周期重新认证/SAR。前端 expires 不主动倒计时，401 也不全局自动登出；排障要以 Server 响应为准。

## 18.12 排查：Ingress、Origin 与 localhost forwarding

1. 确认 Ingress host、TLS Secret、class、DNS/路由和 NetworkPolicy selectors/allowCIDRs；Chart 强制 Ingress TLS=true。
2. TLS 在代理终止时，Server 不从 Forwarded/X-Forwarded-Proto 推同源 scheme；配置精确 `ALLOWED_ORIGINS=https://host[:port]` 和 `SECURE_COOKIES=true`。
3. cookie 为 Path=/、SameSite=Strict，session HttpOnly、CSRF 非 HttpOnly；登录响应无 Max-Age，logout 用 MaxAge=-1/Unix(1,0) 清理。
4. CLI direct HTTPS 私有 CA 用 `--certificate-authority`；direct URL 不支持 base path，insecure/tls-server-name 不继承。
5. `kubecap web` 和 `kubectl cap web` 只监听 127.0.0.1；查 `<release>-server` Service、Ready Pod、SPDY 权限、本机防火墙/VPN。
6. policy 的 `--server` 是 KubeCAP URL，其他命令是 Kubernetes API；policy 登录 token 用 token-file/KUBECAP_TOKEN，不是公共 `--token`。
7. Secure loopback 手工补 cookie 只覆盖数值 loopback 的 CLI 特例，不能作为普通 HTTP 部署方案。

forward startup/close 各 10s，但 Service/Pod discovery 没有统一全操作 deadline；长期卡住需检查 client request-timeout/context，而非宣称已有全路径超时。

## 18.13 排查：PCAP 拒绝、警告与临时文件

1. 确认 viewpayload、CSRF、namespace/session、显式 from<to；流量发生前 storeRaw 必须开启，事后不能补 raw。
2. 404 表示无 canonical metadata；409 表示全缺 raw 或 mixed metadata/raw link types，后者指定 generation/缩小范围。
3. 429 是并发或 aggregate 饱和，Retry-After=1；413 是单文件 spool 超限；503 是普通 snapshot/迭代失败；500 是 spool/finalize 或内部 key/order/link 不一致。
4. 查 `Kubecap-Missing-Packets` 与 `Kubecap-Truncated`；部分缺失允许成功，缺 raw 的记录不进入文件。文件只有 classic PCAP header+records，没有 manifest/sidecar/trailer。
5. 用 `tcpdump -nn -r <file>` 验证格式；当前 Wireshark GUI/CLI NOT VERIFIED。
6. Server 在完整单查询 snapshot 迭代、校验、spool 成功前不提交 200；copy 失败 abort 且不写成功 audit。
7. 正常获取 reservation 后会 close/remove/release；进程/container restart 的 orphan reclaim、unlink/物理占用报告、stalled-client progress deadline仍需硬化。部署者还应评估 ephemeral-storage requests 和文件系统余量。

export reservation owner 是 Router，mutex 保护 active/bytes，sync.Once release；默认并发 2、单文件 1GiB、aggregate 2GiB，Chart emptyDir 同 2GiB。逻辑记账不含全部文件系统开销。

## 18.14 排查：TLS 续期与 CA rotation 停住

当前状态机 owner 是 Server platformtls manager；启动 Ensure 一次，之后每小时、单次 10s。leaf 90 天、CA 10×365 天、到期前 30 天续期；不热加载 TLS config，通过先 Agent 后 Server rollout 读取 Secret。

```text
stable --leaf 到期--> 保 CA 重签两张 leaf -> rollout -> stable
stable --CA 到期---> trust：old+new CA bundle、保留旧 leaf、rollout
trust --全部 active Pods Ready 且 trust fingerprints 匹配-->
       leaves：签 new-CA leaves、rollout
leaves --全部 active Pods Ready 且 leaves fingerprints 匹配-->
       stable：只保留 new CA、rollout
```

排查步骤：只查看 Secret annotations/证书元数据，不输出私钥；确认两端所有目标 active Pod 存在、Running+Ready且 annotation 匹配当前阶段；trust 未全 Ready 不签新 leaves，leaves 未全 Ready 不移除旧 CA；查 refresh 日志和 secrets/deployments/daemonsets RBAC。重启可从 Secret phase/data 恢复，坏旧 CA key 会启动 staged replacement。真实集群 CA rotation 仍 NOT VERIFIED，Go 混合握手单测不能替代它。

## 18.15 安全证据与操作后续

CI 上传以及共享/归档证据只应包含日志、去敏 txt/json 和非敏感资源摘要；CI 显式不上传 kubeconfig、PEM、token 或 PCAP，Kind cluster 最后总是删除。本地 harness 证据目录可能含 kubeconfig、PEM、token 或 PCAP，必须按敏感材料隔离，上传前生成单独去敏副本，不能因目录是手工保留的就视为可分享。browser diagnostics 仅保留 7 天。分享前检查日志/资源是否含敏感 namespace、用户配置或业务信息；不要把本地 `/tmp` 当持久 release artifact。

操作后续必须保持独立评审：接线六个未生产观测指标并加生产路径测试；修正 rate_packet/rate_byte label；扩大 audit 前先做隐私评审；补 PCAP orphan/progress/物理占用治理；补 port-forward 全操作期限；增加 Server/Agent Pod 硬化；为 admin 建受控 scrape；真实执行 uninstall、CA rotation 和内核/Wireshark 矩阵。详见[限制与路线图](20-limitations-and-roadmap.md)。

## 18.16 测试证据与源码索引

`internal/observability/metrics_test.go` 覆盖无敏感 labels、零 baseline、audit JSON、PodIP/IPv6 admin 和非法 IP；`internal/serverapi` 覆盖 readiness fail closed、SAR/Origin/CSRF、live gap、export 资源与提交边界；`internal/ingest`、`internal/storage/clickhouse` 覆盖损失守恒、重试和真实容器语义。当前 CI run [46926038596](https://github.com/kubenetworks/kubecap/actions/runs/46926038596) 在 `3d9b72e` 四 job SUCCESS；30 分钟 performance/90 秒 overload 来自独立 Kind 运行，不由该 CI 执行。

一手源码：[指标与 admin](../../internal/observability/metrics.go)、[audit](../../internal/observability/audit.go)、[Agent 指标调用](../../internal/controller/agent_client.go)、[ingestion 指标](../../internal/ingest/ingester.go)、[Store 指标](../../internal/storage/clickhouse/store.go)、[认证/readiness](../../internal/serverapi/auth_handlers.go)、[SAR/Origin/CSRF](../../internal/serverapi/router.go)、[WebSocket](../../internal/serverapi/websocket.go)、[PCAP](../../internal/serverapi/export.go)、[Server 生命周期](../../cmd/kubecap-server/main.go)、[证据边界](../../.superpowers/sdd/final-current-review.md)。
