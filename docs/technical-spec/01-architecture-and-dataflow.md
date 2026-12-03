---
title: KubeCAP 总体架构与数据流
date: 2026-12-03
status: 当前实现（as-built）
scope: 单副本 Server、同节点 Agent、ClickHouse、控制面与数据面的依赖、信任边界、部署拓扑、资源所有权和端到端数据流
source_baseline: f8d7130aa06992aaac88fc354b26e165d039bf8f；其后 3d9b72e 仅调整一个测试等待条件
---

# 1. 目的、范围与阅读边界

本分册说明当前源码实际组成的 KubeCAP 平台，而不是从早期设计推导目标架构。重点是组件怎样连接、谁拥有哪个异步任务、数据在哪一个观测点被视为收到/写入/发布，以及容量、认证和故障怎样跨组件相互作用。

- CRD 的逐字段规则、冲突和状态公式见[《Kubernetes 资源合同》](./02-kubernetes-resources.md)。
- 启动、rollover、断连、受控停止、关闭和卸载的逐步状态机见[《采集生命周期》](./03-capture-lifecycle.md)。
- 全局背景、完整 HTTP/存储/协议合同和证据定义见[总技术规格](../technical-spec.md)。

**非目标**：本系统不提供 Server 多副本 HA、跨副本 live 广播、hostNetwork 目标按 Pod 隔离、Windows Agent、TLS 明文解密、任意 BPF/SQL/shell 通道或完整 Wireshark 协议能力。OpenSSL/BoringSSL/Node、Go TLS、Java TLS 分属未实现的后续范围。

## 1.1 必须区分的事实层级

| 词语 | 当前实现中的准确含义 |
| --- | --- |
| Agent `Sent` | 引擎成功写入自己的输出 channel；不是 Controller 收到，更不是数据库确认。 |
| Controller `Received` 输入 | Agent client 实际写入 packets channel，随后 Ingester 从该 channel 取包。 |
| `Persisted/Written` | 一次 `WriteBatch` 对三个非空表顺序执行后整体返回成功；不是三表事务证明。 |
| `Published` | `WriteBatch` 成功后已调用 `Hub.PublishBatch`；失败批不发布。 |
| `Running` | Controller 已收到并验证首条 Info；libpcap 的早 Info 不证明 tcpdump 已 ready。 |
| `transportLossUnknown` | 末端 Agent transport 是否无法完整对账的粘滞位，不能由数值计数器替代。 |

# 2. 总体部署拓扑与控制面/数据面

```text
                         Kubernetes API
                    TokenReview / SAR / CRD / Pod
                       ^                    ^
                       |                    |
用户 bearer -> 浏览器/CLI -> HTTPS Ingress    |
                         |    或 SPDY       |
                         |    loopback      v
                         +-------> 单副本 Server Deployment
                                   :8080 明文 HTTP + 嵌入 React
                                   POD_IP:9090 明文 GET /metrics
                                      |  |  |
                        reconcile ----+  |  +---- native TCP -> ClickHouse
                        CRD/Pod          |               packets
                        TokenReview/SAR  |               packet_payloads
                                         |               protocol_messages
                                  mTLS gRPC
                                         v
                         每 Linux 节点一个 hostNetwork Agent :9443
                           GetInfo / Capture / StopCapture
                                      |
                           完整 ContainerID -> /proc PID
                                      |
                     +----------------+----------------+
                     |                                 |
               TC/eBPF（宿主 veth）              nsenter + tcpdump
               ingress + egress                   目标 netns
                     |                                 |
                     +---- Info / PacketBatch / Stats -+
                                      |
                                      v
                         Server Ingester -> Decoder/Reassembly
                                      |
                    整批 ClickHouse 成功后才 -> live Hub -> WebSocket
                                      |
                           REST 历史查询 / PCAP export
```

| 平面 | 当前职责 | 不包含的职责 |
| --- | --- | --- |
| 用户控制面 | CLI/Web 创建、更新、删除 `CapturePolicy`，登录和查看状态。 | 浏览器不直接连接 Agent 或 ClickHouse。 |
| Kubernetes 控制面 | Policy controller 选择最老策略、解析 owner、创建/接管 Session；Session controller 管理代次。 | Agent 不访问 Kubernetes API。 |
| 采集数据面 | Server 经 mTLS 调用同节点 Agent；Agent 在目标 netns 或宿主 veth 抓包。 | 不向业务容器上传工具，也不要求业务镜像有 shell。 |
| 分析数据面 | Server 解码、TCP 重组、HTTP/1.x/DNS 关联、写 ClickHouse、历史/live/PCAP。 | 没有跨 Server 副本共享的 Hub、session 或重组状态。 |
| 平台运维面 | TLS Secret/rollout、readiness、独立 metrics listener、audit。 | 不提供 metrics Service/Monitor，也没有外部持久化浏览器会话。 |

# 3. 组件依赖、调用方与被调用方

| 组件 | 主要输入 | 调用/依赖 | 输出与所有权 |
| --- | --- | --- | --- |
| `cmd/kubecap-server` | 信号、`--listen`、环境、K8s config | TLS manager、ClickHouse、controller-runtime、Ingester、HTTP servers | 进程级启动/关闭；最后关闭 Store。 |
| `cmd/kubecap-agent`（Linux） | 信号、`--listen`、TLS_DIR/PROC_ROOT/NODE_NAME | locator、eBPF/libpcap、gRPC server | Agent 进程和共享 eBPF engine 的关闭。 |
| `internal/serverapi` | cookie、Origin/CSRF、REST/WS 参数 | TokenReview、SAR、K8s client、Store、Hub | 用户授权边界、DTO 脱敏、查询和导出响应。 |
| `internal/controller.PolicyReconciler` | Policy/Pod watch | K8s Policy/Pod/ReplicaSet/Session API | 最老策略 Conflict 状态；每 Pod UID 的 Session 创建/接管。 |
| `internal/controller.SessionReconciler` | Session/Pod/Policy/Agent watch | Agent client、Ingester、K8s status | Session run map、代次、计数、Ready/phase。 |
| `internal/controller.AgentClient` | PodIP、`capture.Request` | Agent `GetInfo/Capture/StopCapture` | 首 Info 校验；有界 packets/stats/error channels；可重复调用的 Stop。 |
| `internal/agent/rpc.Service` | proto CaptureRequest | 全局 generation coordinator、Composite engine | 首 Info 协议、256 包组帧、Stats、终止 drain。 |
| `agent.Composite` | 请求模式与静态能力 | eBPF 或 libpcap | 模式选择；仅 auto 的前置 capability 错误可回退。 |
| `internal/agent/target` | qualified 64-hex ContainerID | `/proc/<pid>/cgroup`、`nsenter ... ip link` | PID、netns 路径、宿主 peer ifindex/接口。 |
| eBPF Manager | Session UUID/gen、过滤和速率 | CO-RE objects、sessions map、共享 ring、TC | Ethernet Packet、方向、内核/队列 Stats、TC/map 清理。 |
| libpcap Engine | netns、interface、BPF、snapLen/rates | `nsenter` + `tcpdump` 子进程 | Linux cooked/Ethernet Packet、Stats、子进程回收。 |
| `internal/ingest.Ingester` | Agent packet channel、SessionMetadata、storeRaw | decoder、Session-local reassembler、共享 budget、Store、Hub | packets/raw/messages 批、每代计数、queue loss。 |
| `internal/protocol` | Packet 与 transient transport 字段 | gopacket、flow map、HTTP/DNS parser | 安全基础 metadata、完整应用 details、消息关联。 |
| ClickHouse Store | 三类记录、结构化查询 | ClickHouse native driver | 有界重试、canonical 查询、raw 和单快照 export。 |
| live Hub/WebSocket | 已持久化 PacketRecord | 每 subscriber 有界 channel | 64 包 chunk、gap envelope；无服务端 replay。 |
| `internal/platformtls` | 共享 Secret、当前 Pod rollout 状态 | K8s Secret、Deployment、DaemonSet | CA/leaf、稳定分阶段 rotation、Pod fingerprint。 |
| React/CLI | 同源 HTTP/WS 或 loopback forward | Server API | 用户视图和策略操作；不是信任决策点。 |

## 3.1 关键公共接口和数据字段

- `capture.Engine.Run(context.Context, Request, chan<- Event) error` 是两种引擎共同接口；`Event` 是 `Info|Packet|Stats`。
- 包业务键为 `(sessionID,generation,sequence)`；每代 sequence 从 1 开始，rate/queue loss 可留下序号洞。
- 消息业务键为 `(sessionID,generation,flowID,messageSequence)`；消息的 `sequence` 只是使其完成的触发包序号，`packetSequences` 保存全部关联包。
- `SessionMetadata` 包含 SessionID、namespace、workload kind/name、Pod name/UID、node；这些值随包进入 ClickHouse，用于授权下推与查询。
- Agent proto 只有 `GetInfo` unary、`Capture` server-stream、`StopCapture` unary。CaptureEvent 首项必须恰好为 Info，之后才是 PacketBatch/Stats。完整字段编号以 `api/agent/v1/agent.proto` 为准。
- Server `Store` 路由接口包含 `QueryPackets`、`QueryMessages`、`ReadRawPacket`、`StreamExport`；`ExportCoverage` 虽仍存在，但不在生产 Router 接口中。

# 4. 监听器、服务与外部网络合同

| 入口 | 默认地址/端口 | 协议与认证 | 超时和暴露边界 |
| --- | --- | --- | --- |
| Server application | `--listen=:8080` | 明文 HTTP；opaque cookie、Origin/CSRF、SAR | `ReadHeaderTimeout=5s`、`IdleTimeout=90s`，无整体 Read/WriteTimeout。 |
| Server admin | `POD_IP:9090` | 仅明文 `GET /metrics`，无应用认证/TLS | `ReadHeaderTimeout=5s`；Chart 默认同 namespace Pod 可访问。 |
| Server Service | Service 8080 -> named `http` | 供 Ingress/port-forward | 只有一个 Service port；没有 admin Service。 |
| Agent | `--listen=:9443`，hostNetwork | mTLS gRPC，TLS>=1.2，固定 URI SAN | readiness/liveness 只是 TCP socket；无 Agent Service。 |
| ClickHouse | native 9000 | DSN/凭据；不是 KubeCAP mTLS | driver `DialTimeout=10s`；demo 另有 HTTP 8123 `/ping` readiness。 |
| Kubernetes/DNS | 常见 443/6443、53 | Server ServiceAccount | Chart egress 是端口规则，不是 apiserver IP 精确 allowlist。 |
| loopback forward | `127.0.0.1:<local>` | SPDY `pods/portforward` 后 HTTP | ready 10s、Close 最多 10s；默认 local port 0。 |

应用路由为登录/logout、workloads、policies、sessions、packets、protocol-messages、export.pcap、live、healthz、readyz；`/metrics` 只在 admin。非 API GET 可提供嵌入 SPA，未知 API/health/ready 路径不 fallback。

Server 的 controller-runtime metrics/probes 均关闭；只使用上述自建监听器。Chart 强制 `server.replicas=1` 且 Deployment strategy 为 `Recreate`。纯默认 values 没有 ClickHouse 地址：`embedded.enabled=false` 且 `dsn=""`，因此必须选择外部 DSN 或 demo。

# 5. 启动依赖与 readiness

1. Server 加载 Kubernetes config，要求非空 `POD_NAMESPACE`。
2. 以 10 秒 context 执行 `platformtls.Ensure`，随后最多 10 秒、每 100ms 检查挂载的 `ca.crt/client.crt/client.key` 非空。
3. 打开 ClickHouse，在 30 秒内执行三次 `CREATE TABLE IF NOT EXISTS` 和三次 `ALTER TABLE ... MODIFY TTL`；失败即启动失败。
4. 建立 controller manager、私有 Prometheus registry、Hub、Ingester、Agent client、应用和 admin listener。
5. 并行运行 application、admin、manager；另起每小时 TLS refresh，每次 10 秒。
6. `/healthz` 固定表示 HTTP 处理路径存活；`/readyz` 用共享 3 秒 context 依次 List 一个 CaptureSession 和 Ping ClickHouse，任一失败为 503。
7. Agent 启动只做 BTF 文件 stat、三个工具 LookPath 和 mTLS listen；其 Pod Ready 不等于一次真实 GetInfo/Capture 成功。

启动早期失败使用独立 10 秒有界 Store.Close；不会把“Helm install --wait 成功”解释为 Session 已 Running 或内核矩阵已验证。

# 6. 完整数据流

## 6.1 从策略到首包

```text
用户                  Server API             Policy controller       Session controller          Agent
 |  POST/PUT Policy      |                       |                       |                         |
 |--Origin+CSRF+token--->|                       |                       |                         |
 |                       |-TokenReview/SAR       |                       |                         |
 |                       |-default+validate------>|                       |                         |
 |                       |-K8s Create/Update---->| oldest/owner resolve  |                         |
 |                       |                       |-Create/handoff Session>|                         |
 |                       |                       |                       |-identity/readiness gates  |
 |                       |                       |                       |-hash + persist generation |
 |                       |                       |                       |-mTLS GetInfo------------->|
 |                       |                       |                       |<-version/capabilities-----|
 |                       |                       |                       |-Capture(now+5min deadline)>|
 |                       |                       |                       |                         |-coordinator
 |                       |                       |                       |                         |-engine/TC/tcpdump
 |                       |                       |                       |<-first Info---------------|
 |                       |                       |                       |-Running + actual mode      |
 |                       |                       |                       |<-PacketBatch / Stats-------|
```

首 Info 之前的 Capture 发出后失败仍可能已有引擎/排队包，因此 Controller 先独立 StopCapture 并把 unknown 置位。GetInfo/版本不兼容发生在 Capture 发出前，不按同一规则自动置 unknown。

## 6.2 包处理、持久化与发布顺序

1. eBPF 在宿主 veth 的 TC ingress/egress 以 `TC_ACT_OK` 旁路抓包；libpcap 在目标 netns 执行 tcpdump。两者统一产生 Packet/Stats。
2. Agent RPC 每批最多 256 包，部分批 10ms flush，应用层单 CaptureEvent 默认上限 3 MiB；Stats 前先 flush。未自定义 gRPC 默认 4 MiB receive limit。
3. Controller 校验 SessionID/generation、link type 和事件结构，深拷贝 bytes；channels 分别为 packets=256、stats=16、terminal=1。
4. Ingester 每个 input packet 先 Received++，再非阻塞写每代 queue；queue 满丢新包并通知 Session `Degraded/IngestionQueueFull`。
5. consumer 解码基础 Ethernet/Linux SLL、IPv4/IPv6、TCP/UDP/ICMP，解析 TCP 重组和 HTTP/1.x/DNS；应用失败不清除基础包。
6. `storeRaw=false` 只不追加 raw；packets 与 protocol messages 照常生成。
7. 达 batchSize 或 timer 到期时调用 Store。写顺序固定 `packets -> packet_payloads -> protocol_messages`，空部分跳过。
8. 只有整个 WriteBatch 成功才增加 Persisted、调用 Hub.PublishBatch、增加 Published。失败批不发布。
9. ClickHouse 每表最多 5 次真实 attempt（首次+4 retry），backoff 为 25/50/100/200ms；重试复用业务键，查询按全列确定性 canonicalization 选版本。
10. Hub 按 Session 分组并切最多 64 包 chunk；每 WebSocket queue 是有界 events，不阻塞 ClickHouse 确认路径。

三表没有跨表事务。若前表已接受、后表失败，Ingester 仍把整批作为未确认损失保守计数；不能据此宣称数据库没有部分行。

## 6.3 读取、live 恢复和 PCAP

- 历史 packets/messages 查询强制 namespace，并对 ReplacingMergeTree 业务键显式选 canonical 版本，不依赖后台 merge。
- packet detail 先以授权 namespace 找 metadata；只有另有 `viewpayload` 才读 raw。raw TTL 到期时仍返回 metadata。
- live 只含持久化后事件且永远脱敏。慢客户端队列被压缩为按 generation 的 inclusive Gap envelope；Hub 不回放。
- 浏览器 WebSocket 重连会主动制造**无 `ranges`** 的 full-Session reconciliation；用 HTTP cursor 查询已持久化部分。Agent 重连不自动生成 Hub Gap。这条重连路径不经过下述 GapRange 缺陷。
- 对 Hub 生成的 Gap，浏览器后续 HTTP 恢复只是当前客户端意图，不是已成立的结果保证：Server 的嵌套 range 实际输出大写 `Generation/FromSequence/ThroughSequence`，浏览器读取小写字段；任何非空 `ranges` 都会直接返回而不回退顶层字段，故单代和多代 Gap 均可能错误匹配零行却仍报告恢复完成。详见第 11 卷第 5.3 节与第 20 卷 COR-06。
- PCAP 在一个 ClickHouse `StreamExport` 快照中 LEFT JOIN metadata/raw，先完整写临时 spool 并校验，再提交 HTTP 200；文件只有 classic PCAP，不含 manifest/sidecar。

# 7. 资源所有权、并发、代次与取消

| 资源/任务 | Owner | 同步与释放规则 |
| --- | --- | --- |
| Session CR 创建/接管 | Policy controller | 无 ownerReference；由 reconciler 管理，避免 handoff/GC 竞争。 |
| Session run map | Session controller | `MaxConcurrentReconciles=1`，另有 `reconcileMu` 串行 Reconcile/stopAll；`mu` 保护 map/pending。 |
| 单 run 状态 | `captureRun` | 自有 mutex 保护 stop、hash、totals、current Stats、stopping、unknown。 |
| Agent Capture incarnation | generation coordinator | 每 Session latest/active/pending；新代取消旧 active 并等完整 handler release。 |
| Stop 句柄 | Agent client/run | `sync.Once`；Capture 发出前注册；先独立连接远端 Stop，再本地 cancel/close。 |
| eBPF Manager | Agent 进程 | 单共享 ring readLoop；attachMu 串行 KubeCAP attach；Close 幂等并等清理。 |
| TC/map 所有权 | eBPF subscriber | 同 ifindex 同时只属于一个 Session；替换先完整 detach/delete，再启动 successor。 |
| tcpdump 子进程 | libpcap Engine | context cancel、关闭 stdout、Kill/Wait；无独立 Manager Close。 |
| Ingester queue/consumer | 每 capture incarnation | 一个 input pump、一个 queue、一个 batch consumer、Session-local processor。 |
| 每代统计句柄 | Controller 调用方 | atomic counters；代结束合入 finalized totals，不靠 Ingester 全局 registry 清理。 |
| TCP flow map | 每代 Session processor | 代结束 Close；共享的只是 Server 级 ReservationBudget。 |
| live subscriber | Hub + WebSocket handler | Hub mutex 保护 registry；unsubscribe `sync.Once` 并 close channel。 |
| ClickHouse 连接 | Server 主进程 | 所有 application/admin/controller worker 退出后才 Close。 |
| TLS 状态 | platformtls Manager + Secret | resourceVersion conflict retry；从 Secret phase/fingerprint 恢复，不依赖内存。 |

关键顺序不变量是：**旧 Agent handler、旧 engine、旧 stream 和旧 ingestion 未结束前，不启动同 Session successor**。Agent 内 coordinator 不是跨 Agent 进程的分布式锁；跨 Agent 替换还依赖 Controller 先完成旧 run、持久化新代以及新 Agent 的 stale TC 清理。

取消路径使用 `context.WithoutCancel` 防止 Server root 先断开 RPC：controlled stop 给远端 Stop 10 秒，Ingester final flush 再给 10 秒写 context。但最后等待 input pumpDone 没有独立 deadline，生产有界性依赖 Agent channel 正常关闭。

# 8. 容量边界及其相互作用

| 层 | 当前边界 | 饱和行为/与下游关系 |
| --- | --- | --- |
| eBPF maps | sessions 1024、共享 ring 16 MiB | ifindex 所有权冲突/ring reserve 失败；ring loss 不分配用户态 sequence。 |
| eBPF/libpcap 过滤 | 每类列表 16；eBPF snapLen 64..2048 | raw BPF、snapLen=0/>2048、非 any 只能 libpcap。 |
| Agent 队列 | eBPF subscriber 256；RPC engine events 256 | 非阻塞/终止核算；queue loss 可造成序号洞。 |
| Agent RPC | 256 packets、10ms、约 3 MiB/event | 单包过大计 transport QueueDropped；discarded 触发 unknown。 |
| Agent replay history | 4096 Session、10 分钟 | 满时拒绝新 ID，不逐出未到期 tombstone；已有 ID 可升代。 |
| Ingester | 每代 queue 10000、batch 5000/500ms | queue 满丢新包并 Degraded；writer 失败触发新代重连。 |
| Reassembly | 每 flow 1 MiB、Server-global 512 MiB、65536 connections | 超限 disable 应用解析并释放该 flow；基础包仍写。 |
| HTTP/DNS 关联 | 每 flow 128 HTTP request、256 DNS query | 不驱逐旧上下文猜测关联；达到上限 disable。 |
| live | Hub 10000 clients、每 client 256 events、64 packets/chunk | 慢客户端压成 Gap，不反压数据库；HTTP 恢复是客户端意图，但真实非空 ranges 当前受 GapRange 大小写正确性缺口影响，不能保证单代/多代正确恢复；无 ranges 的重连 full-Session 路径另论。 |
| auth | session 4096/每 user 128、CSRF 4096、SAR 4096/每 user 512 | 容量满拒绝新登录状态或不缓存新 SAR；lazy sweep。 |
| export | 并发 2、单文件 1Gi、进程总 2Gi | 429/413；专用 emptyDir.sizeLimit 同为 2Gi。 |
| Server/Agent Pod | 默认 limit 1Gi / 256Mi | 这是容器限制，不等于 512 MiB 逻辑重组 ledger 或性能门限。 |

正常负载下 queue 不应持续积累；过载时允许明确 rate/ring/queue/write loss，但不得无限阻塞、无限重试或把失败批发布为 live。raw 默认 24h TTL，metadata/messages 默认 168h，因此 raw 可先于 metadata 消失，这不是 ingestion drop 的替代指标。

# 9. 信任边界与安全合同

## 9.1 用户到 Server

- 登录只接受明确允许的 Origin，TokenReview 成功后保存随机 opaque session，不保存 bearer token；普通 API 不接受 Authorization bearer 代替 cookie。
- policy 写和 logout 要 Origin+CSRF；live 要 Origin；PCAP GET 仍需 CSRF，缺 Origin 时要 same-origin fetch metadata 和合法 Referer。
- 所有流量接口按 namespace 对 core `pods` 自定义 verb 做 SAR，`Allowed && !Denied` 才通过，nil/API error fail closed。
- `capture` 管 policy mutation；`viewtraffic` 管 sessions/packets/live；`viewpayload` 管完整 details/raw/export。`viewpayload` 不隐含 `viewtraffic`，但 export 自身只查 viewpayload。
- SAR allow/deny 缓存 30 秒；WebSocket 握手后不周期复核。Server 高权限 ServiceAccount 不能替代用户 SAR。

## 9.2 Server 到 Agent 与主机

| 对端 | 固定 URI | EKU/验证 |
| --- | --- | --- |
| Agent server leaf | `spiffe://kubecap/agent` | ServerAuth；Server 手动验 CA/链和 URI，动态 PodIP 不是证书身份。 |
| Server client leaf | `spiffe://kubecap/server` | ClientAuth；Agent `RequireAndVerifyClientCert` 并验 URI。 |

Agent 的授权是 delegated authorization：它只认证共享 Server credential，不执行 TokenReview/SAR，也不把终端用户、namespace、Policy 与请求中的 `pod_uid/container_id` 关联。所有用户授权 MUST 在 Server 完成。该共享 client credential 泄露可让持有者冒用 Server，在主机权限可及范围内跨 namespace 采集。

Agent 是 root、hostPID、hostNetwork，默认非 privileged 但添加 SYS_ADMIN、SYS_PTRACE、NET_RAW、NET_ADMIN、BPF、PERFMON、SYS_RESOURCE、IPC_LOCK，未 drop ALL。Localhost seccomp 文件必须预先安装到每个节点 `/var/lib/kubelet/seccomp/kubecap/kubecap-agent.json`；Chart 不写节点文件。hostNetwork NetworkPolicy 是否生效取决于 CNI，mTLS 不能省略。

## 9.3 Server、ClickHouse 与浏览器数据边界

- ClickHouse 可保存完整 target、headers、body details 和 raw bytes；DSN、数据库凭据、存储与导出均属敏感边界。
- 无 viewpayload 的历史响应递归移除 body/raw/敏感 headers，target 去 query/fragment/userinfo；live 即使用户有 viewpayload 也始终脱敏。
- raw 只能经授权 namespace 的 canonical metadata 读取；孤儿 raw 不可读。PCAP 需要 viewpayload、CSRF，并只有完整复制成功才写 export audit。
- admin metrics 无身份/token/payload label，但端口本身无认证；同 namespace 被视为可信 scrape 域。
- demo ClickHouse 单副本、无 resources/securityContext、使用 unauthenticated default user，仅靠 NetworkPolicy，只适合评估。

# 10. 配置、固定常量与可配置性

## 10.1 Server 运行配置

| 环境/flag | 默认 | 说明 |
| --- | --- | --- |
| `--listen` | `:8080` | 唯一应用 listen flag，不是 env。 |
| POD_NAMESPACE / POD_IP | 必填 / 实际必填 | 平台 namespace；admin bind 必须是合法 IP。 |
| TLS_SECRET / TLS_DIR | kubecap-mtls / /etc/kubecap/tls | 共享 CA/leaf Secret 和挂载目录。 |
| SERVER_NAME / AGENT_NAME | kubecap-server / kubecap-agent | rollout 与 Ready gate 名称。 |
| AGENT_NAMESPACE / AGENT_PORT | POD_NAMESPACE / 9443 | Agent 查询范围与 mTLS 端口。 |
| ALLOWED_ORIGINS / SECURE_COOKIES | 空 / false | Ingress 由 Chart 配成精确 https origin 和 true。 |
| ADMIN_PORT | 9090 | 独立 metrics 端口。 |
| LOGIN_PER_PEER_PER_MINUTE / LOGIN_GLOBAL_PER_MINUTE | 10 / 100 | 正整数固定窗口。 |
| INGEST_QUEUE_SIZE / CLICKHOUSE_BATCH_SIZE / CLICKHOUSE_BATCH_INTERVAL | 10000 / 5000 / 500ms | 前两者入口要求正整数；非正 duration 最终回退默认。 |
| LIVE_QUEUE_SIZE | 256 | 每 WebSocket client events。 |
| EXPORT_CONCURRENCY / EXPORT_SPOOL_LIMIT / EXPORT_TOTAL_SPOOL_LIMIT | 2 / 1Gi / 2Gi | 正数且 total>=per-file。 |
| EXPORT_TEMP_DIR | 空（OS temp） | Chart 设 `/var/tmp/kubecap/exports`。 |
| CLICKHOUSE_DSN / CLICKHOUSE_ADDRESS | 二选一 | DSN 要 tcp scheme 和非空 host；两者皆空失败。 |
| CLICKHOUSE_DATABASE / USERNAME / PASSWORD | kubecap / 空 / 空 | 非空 env credentials 优先 DSN userinfo。 |
| CLICKHOUSE_METADATA_TTL / CLICKHOUSE_RAW_TTL | 168h / 24h | 正且整数小时。 |

`POD_NAME` 由 Chart 注入但 Server 源码不读取；`KUBECAP_VERSION` 不是运行时版本来源。Agent 只有 TLS_DIR=/etc/kubecap/tls、PROC_ROOT=/proc、NODE_NAME 环境及 `--listen=:9443`，不能通过 env 改 BTF 路径、工具路径或链接版本。

## 10.2 固定时间/协议常量

- Capture start TTL 5 分钟，Agent 最大接受未来 10 分钟；当前只在入口检查一次，不是 pending 激活硬截止。
- eBPF/libpcap 周期 Stats 5 秒，终止 Stats 写预算 10 秒；target/tcpdump stderr 64 KiB。
- Controller reconnect 250ms 起步、5 秒封顶、向下 50% jitter；外层 Pending 的 2 秒 RequeueAfter 是另一套机制。
- TLS leaf 90 天、CA 10×365 天、到期前 30 天续期；Ensure 启动一次、以后每小时，每次 10 秒。
- Server 迁移 30 秒、readiness 3 秒、总关闭预算 10 秒；Agent GracefulStop 和 eBPF Close 共享 10 秒。
- WebSocket write 10 秒、ping 50 秒、pong/read 60 秒、read limit 1024、buffers 4096/4096。

# 11. 错误、可观测性与敏感数据边界

| 观测面 | 当前行为 |
| --- | --- |
| Session | phase、Ready reason/message、实际 mode/fallback、generation、Received/Written/Dropped、粘滞 unknown。 |
| HTTP | 常规错误为 `{"error":{"message":"..."}}`；ServeMux 未知路由/方法可为标准 404/405。 |
| Agent gRPC | 参数 InvalidArgument、过期 DeadlineExceeded、stale FailedPrecondition、history 满 ResourceExhausted、普通引擎错误 Internal。 |
| 已接线 metrics | Agent packet/drop、ingest、queue、ClickHouse calls/attempts/accepted、重组、WebSocket、TokenReview/SAR。 |
| audit | stderr slog JSON：login_failure、成功 policy_change、完整成功 export；不写 token、私钥、raw、headers 或 SQL 错误。 |

以下指标**已声明但生产未接线**：`active_captures`、`agent_reconnects_total`、`agent_fallback_total`、`tcpdump_exits_total`、`clickhouse_batch_size`、`clickhouse_write_latency_seconds`。对应单测只是手工调用方法验证渲染，不能把缺失序列解释为零事件或真实延迟。

Controller 给 drop metrics 传 `rate_packet/rate_byte`，但 allowlist 不含这两项，二者当前都归入 `packets_dropped_total{reason="other"}`。audit 也没有成功 login/logout、普通读取和 SAR 拒绝事件，login_failure 的 identity/namespace 当前为空。

# 12. 验证证据与测试索引

## 12.1 当前 CI 与独立性能证据

当前 GitHub Actions **run 46926038596** 在 `3d9b72e` 为 SUCCESS，四个 job 全部通过：Go unit/race/vet、ClickHouse integration、Web unit/build/Playwright、三节点 Kind functional/security。CI 不运行 30 分钟 acceptance/90 秒 overload；性能证据来自独立 Kind 运行。

最终独立 acceptance 在 arm64 Linux 6.8 Kind/ClickHouse 25.8 上运行完整 30 分钟：8,911,340 live packets 与相同 ClickHouse accepted delta，live p95=511.616751ms，零 live gaps/read errors/future-dated，最大 Server RSS 160,579,584 bytes，内部 queue drops=0。默认 overload 也通过，31,069 drops 精确分解为 Agent queue 1,702、ingest queue 260、ingest write 29,107，恢复后每 Session Written 增长且可查询。overload 没有 live recorder，其零 live 字段不是 live-overload 证明。

## 12.2 代表性测试（按实际执行层区分）

| 层 | 文件与场景 |
| --- | --- |
| unit/race | `internal/controller/*_test.go`：owner、冲突、代次、pre-Info Stop、真实 mTLS；`internal/agent/rpc/*_test.go`：framing、coordinator、tombstone、drain。 |
| unit/race | `internal/ingest/*_test.go`、`internal/protocol/*_test.go`：queue/drop 守恒、final flush、publish-after-write、HTTP/DNS 关联和预算。 |
| integration | `internal/storage/clickhouse/integration_test.go` 的 9 个 ClickHouse 25.8 testcontainer 场景；不存在 `tests/integration/` 目录。 |
| Kind | `tests/e2e/rollout_test.go`：rollout、双引擎、fallback、Agent replacement、ClickHouse outage、RBAC、HTTPS、PCAP tcpdump 读取。 |
| 性能 | `tests/e2e/performance_test.go` 与 `performance_evidence_test.go`：默认资格、稳定代次、独立计数和 overload disposition；仅独立运行有上述性能结论。 |
| Web | Vitest/Playwright 在 CI 通过；可选 `web/src/api.test.mjs` 仍是 RED fixture，不称所有 Web 脚本通过。 |

Linux 5.8/5.15/6.1/6.6 × amd64/arm64 八行均 **NOT VERIFIED**；Wireshark GUI/CLI、真实集群 uninstall、真实 CA rotation 和其他 CNI/内核组合也 **NOT VERIFIED**。当前产品 READY 审查不等于完整支持矩阵完成。

# 13. 已知限制与后续修正

1. **eBPF CIDR family 正确性缺口**：ABI 未保存地址族，`/0` 和部分短前缀可跨 IPv4/IPv6 误匹配；后续必须保存/检查 family 并加回归。
2. **启动期限偏差**：合法 pending 等前任超过 start deadline 后仍可激活；若需要激活硬截止，必须修改 pending context 和测试。
3. **干净 EOF**：Info 后普通 EOF 只进入 AgentStreamEnded/无 backfill 重连，不因 EOF 本身 latch unknown；不能宣称所有非受控结束都 unknown。
4. **libpcap readiness**：Info 在 FindPID/cmd.Start/PCAP header 前，初始 linkType=0；后续包 link type 才来自 PCAP header。
5. **过滤覆盖差异**：eBPF 不解 VLAN、IPv4 分片或 IPv6 扩展头；libpcap 与 eBPF 不是任意 cBPF 等价层。
6. **多表非原子与迁移有限**：WriteBatch 失败可留下部分行；schema migration 只有 CREATE IF NOT EXISTS 和 MODIFY TTL，不迁移旧列/engine/partition/ORDER BY。
7. **final flush 前提**：最后 pumpDone 无独立 timeout；生产依赖 Agent channels 正常关闭。
8. **PCAP 运维硬化**：进程重启后的 orphan spool reclaim、unlink 物理占用报告、stalled-client progress deadline 仍需后续工作。
9. **部署安全限制**：Server 未显式 cap-drop/read-only-rootfs/seccomp；Agent 高权限且 hostNetwork policy 依 CNI；默认 latest/独立 image tags 不保证同 release。
10. **认证窗口**：bearer 提前吊销不终止已建 8 小时 opaque session，SAR 另有 30 秒缓存，WS 不周期复核。
11. **前端异步缺口**：Session 下拉切换未使 pending detail request 失效，旧 Session 响应可能重填新选择；后续需纳入 Session identity guard。
12. **GapRange JSON 正确性缺口**：Server 嵌套 range 输出大写 Go 字段，浏览器读取小写且非空 ranges 不回退顶层；真实单代/多代 Hub Gap 可错误完成为空恢复。后续须统一小写 wire DTO/JSON tags，并增加真实 Server JSON→浏览器的单代和多代回归；见第 20 卷 COR-06。

# 14. 一手源码索引

| 主题 | 路径（均相对仓库根目录） |
| --- | --- |
| 进程与关闭 | `cmd/kubecap-server/main.go`、`cmd/kubecap-server/shutdown.go`、`cmd/kubecap-agent/main.go`、`cmd/kubecap-agent/shutdown.go` |
| 控制面 | `internal/controller/policy_controller.go`、`session_controller.go`、`conversion.go`、`agent_client.go` |
| Agent 公共合同 | `internal/capture/types.go`、`internal/capture/mode.go`、`api/agent/v1/agent.proto`、`internal/agent/rpc/` |
| 采集实现 | `internal/agent/target/`、`internal/agent/ebpf/`、`internal/agent/libpcap/`、`internal/agent/composite.go` |
| 数据面 | `internal/ingest/`、`internal/protocol/`、`internal/traffic/types.go`、`internal/storage/clickhouse/` |
| 用户/API | `internal/auth/`、`internal/serverapi/`、`web/src/`、`internal/cli/` |
| 部署/安全 | `charts/kubecap/`、`internal/platformtls/manager.go`、`internal/observability/metrics.go` |
| 验证 | `.github/workflows/ci.yml`、`tests/e2e/`、`.superpowers/sdd/final-current-review.md` |

继续逐字段变更前先读[资源分册](./02-kubernetes-resources.md)；改变停止、重连或升级语义前先读[生命周期分册](./03-capture-lifecycle.md)，并同步[总技术规格](../technical-spec.md)。
