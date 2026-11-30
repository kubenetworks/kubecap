# KubeCAP 子项目 A：eBPF 持续抓包与原生 Web 分析平台

- 日期：2026-11-30
- 状态：设计已确认，等待实施计划
- 目标仓库：`github.com/kubenetworks/kubecap`
- 本文范围：子项目 A，eBPF 高性能采集核心及完整的使用闭环

## 1. 背景

当前仓库只有一个基于 `libpcap/gopacket` 的本机网卡抓包命令。它接收网卡名，输出少量 IPv4/TCP 字段，没有 Kubernetes Pod 关联、远程采集、持久化、Web UI 或权限控制。

目标是把 KubeCAP 建成一个集群内持续流量分析平台：用户通过网页为选定的 Deployment 或 StatefulSet 开启抓包，节点 Agent 使用 eBPF 或 libpcap 采集流量，Server 实时解析并写入 ClickHouse，浏览器提供类似 Wireshark 的包列表、协议树和十六进制视图。

总体发布目标还包括 TLS 明文观测和更多协议，但这些能力需要独立设计、实现和验证，不能归入单个子项目。

## 2. 子项目划分

### A. eBPF 高性能采集核心（本文）

- TC/eBPF、ring buffer、CO-RE 和 libpcap 回退
- 对选定工作负载持续抓包并跟随 Pod 重建
- Kubernetes CRD、DaemonSet Agent、单副本 Server
- ClickHouse 实时及历史数据存储
- Kubernetes Token 登录和 namespace 级授权
- 原生 Web 三栏分析器
- Ethernet、IPv4/IPv6、TCP、UDP、ICMP、DNS、HTTP/1.1
- 基础 TCP 重组、结构化过滤和 PCAP 导出

### B. OpenSSL、BoringSSL 与 Node TLS

独立 spec 将定义 uprobe/uretprobe、库识别、Build ID、符号/偏移适配以及 Node 内嵌 BoringSSL 的版本矩阵。

### C. Go `crypto/tls`

独立 spec 将定义 Go 版本、寄存器 ABI、stripped 二进制、内联和 CPU 架构适配矩阵。

### D. Java TLS

先进行独立 PoC，验证不同 JDK/JSSE 构建是否存在稳定且非侵入的纯 eBPF 采集点。没有稳定接口的构建明确不支持明文采集；不通过隐式注入 JVM Agent 扩大能力。

后续阶段还包括 HTTP/2、HPACK、gRPC、TLS 元数据增强、MySQL、PostgreSQL、Redis、依赖图、对象存储快照和 Server 多副本高可用。每个子项目单独进入 spec → plan → implementation 流程。

## 3. 子项目 A 目标与非目标

### 目标

1. 不修改业务 Deployment/StatefulSet，不向业务容器上传工具，不依赖业务容器的 shell。
2. 对指定工作负载持续抓包，滚动更新或重建后自动覆盖新 Pod。
3. 默认使用 eBPF，在不满足能力时按明确规则回退到 libpcap。
4. 在网页实时查看数据包、协议字段和原始字节，并查询历史数据。
5. 将原始字节重建为 Wireshark 可读取的 PCAP。
6. 支持本地 port-forward 和 HTTPS Ingress 两种访问方式。
7. 对认证、namespace 隔离、原始载荷访问和导出进行服务端授权。
8. 在过载和依赖故障时有界降级，并准确暴露丢包及数据缺口。

### 非目标

- 不完整复刻 Wireshark，也不兼容 Wireshark 显示过滤器语法。
- 不在子项目 A 中提供 TLS 明文解密或 eBPF TLS probes。
- 不支持 hostNetwork Pod 的按 Pod 隔离采集。
- 不支持 Windows 节点或非 Linux Agent。
- 不支持全集群默认无差别抓包。
- 不提供 Server 多副本、高可用或跨副本实时广播。
- 不引入多种数据包数据库适配层；子项目 A 只支持 ClickHouse。

## 4. 用户使用方式

### CLI 入口

构建两个共用代码的入口：

- `kubecap`
- `kubectl-cap`，安装后使用 `kubectl cap`

两者支持标准 kubeconfig/context 参数及以下命令：

```shell
# 使用外部 ClickHouse
kubecap install --set clickhouse.dsn=tcp://clickhouse.database.svc:9000

# 或使用仅用于体验的单副本 ClickHouse + PVC
kubecap install --set clickhouse.embedded.enabled=true

kubecap status
kubecap web
kubecap policy list --namespace shop
kubecap policy apply -f policy.yaml
kubecap policy delete payments --namespace shop
kubecap uninstall --yes
```

`install`、`status` 和 `uninstall` 使用内嵌的 Helm Chart，避免 CLI 与 Helm 各自维护一套清单。Chart 同时可独立用于 `helm install/upgrade/uninstall`。默认 release 和 namespace 分别为 `kubecap`、`kubecap-system`。内嵌 ClickHouse 只用于快速体验，不作为生产高可用方案；生产部署使用外部 ClickHouse，连接凭据引用 Kubernetes Secret，且不得写入日志。

`policy` 命令通过 Server API 操作，使用 `--token-file` 或 `KUBECAP_TOKEN` 认证，避免把 Token 直接暴露在进程参数中。`--server` 指定已可访问的 Server URL；未指定时命令自动建立临时 localhost port-forward，并在完成后关闭。策略命令不绕过网页使用的授权检查。`web` 建立到 Web Service 的 localhost port-forward 并打开浏览器；Kubernetes Token 在网页登录。

`uninstall` 只删除 KubeCAP 拥有的 Helm 资源和 CRD。ClickHouse 及其数据默认保留，由 TTL 或管理员单独清理。

### 网页流程

1. 用户通过 `kubecap web` 或 Ingress 打开页面。
2. 用户提交 Kubernetes bearer token。
3. 用户选择有权限的 namespace 和工作负载，配置过滤、限速和保留原始字节的选项。
4. Server 创建 `CapturePolicy`，Controller 为匹配 Pod 建立会话。
5. 网页实时显示数据包；滚动更新后自动出现新 Pod 的会话。
6. 用户查询历史数据、查看协议详情和 hex，或导出单个会话的 PCAP。

## 5. 总体架构

```text
CapturePolicy CRD
       │
       ▼
Controller（单副本 Server 内）
       │ 解析工作负载、Pod、节点和 Agent
       ▼
DaemonSet Agent
       │ 默认 TC/eBPF + ring buffer
       │ 回退 nsenter + tcpdump
       ▼
统一 PacketEvent gRPC 流
       │
       ▼
Ingestion / Protocol Parsers
       │ 批量写入
       ▼
ClickHouse
       │
       │ 写入成功后实时广播；HTTP 查询历史
       ▼
React 原生 Web 分析器
```

Server 同时托管 React 静态资源、HTTP API 和 WebSocket。Agent 不连接 Kubernetes API；Server 通过 Kubernetes 获取 Agent Pod IP，并通过 mTLS gRPC 连接。Agent 不创建面向用户的 Service，NetworkPolicy 默认只允许 KubeCAP Server 访问其 gRPC 端口。

## 6. 组件和代码边界

### 进程入口

- `cmd/kubecap`：独立 CLI。
- `cmd/kubectl-cap`：kubectl 插件入口。
- `cmd/kubecap-server`：Controller、采集接入、API 和前端静态资源。
- `cmd/kubecap-agent`：节点采集及 gRPC 服务。

入口只负责配置、日志、信号和退出码，不包含业务逻辑。

### 内部组件

- CLI：安装生命周期、port-forward 和策略 API 客户端。
- Controller：策略 reconcile、工作负载/Pod 解析、会话生命周期、Agent 选择和重连。
- Agent capture manager：会话互斥、采集实现选择、子进程或 eBPF 生命周期。
- Target locator：容器 ID、主机 PID、网络命名空间和宿主侧接口发现。
- eBPF engine：对象加载、TC attach、map 配置、ring buffer 和统计。
- libpcap engine：`nsenter + tcpdump` 进程及 PCAP 读取。
- Ingestion：统一事件、队列、序号、批量写入和实时广播。
- Protocol parsers：输出统一字段树和应用消息，不依赖 UI 类型。
- ClickHouse store：schema migration、写入、查询、TTL 和 PCAP 数据读取。
- API：认证、授权、策略、会话、查询、导出和 WebSocket。
- Web：虚拟列表、协议树、hex、过滤和会话状态。

现有模块路径 `github.com/wencaiwule/kubecap` 修正为 `github.com/kubenetworks/kubecap`。旧本机抓包命令由新 CLI 替代，不保留全局 pcap handle 和解码层变量。

## 7. Kubernetes 资源模型

### CapturePolicy

`CapturePolicy` 是 namespaced CRD，声明一个持续抓包目标。核心字段：

| 字段 | 规则或默认值 |
| --- | --- |
| `workloadRef.kind` | `Deployment` 或 `StatefulSet` |
| `workloadRef.name` | 同 namespace 中已存在的工作负载 |
| `captureMode` | `auto`、`ebpf` 或 `libpcap`，默认 `auto` |
| `interface` | 默认 `any`；eBPF 仅支持默认宿主 veth 语义 |
| `filter` | 结构化协议、CIDR 和端口过滤 |
| `bpfFilter` | 仅 libpcap 执行的 tcpdump 过滤表达式 |
| `snapLen` | 默认 2048；eBPF 范围为 64–2048；`0` 表示完整包并强制 libpcap，大于 2048 时也只能使用 libpcap |
| `storeRaw` | 默认 `true`，控制原始字节保存及 PCAP 导出 |
| `maxPacketsPerSecond` | 默认 1000，必须大于 0 |
| `maxBytesPerSecond` | 默认 1048576，必须大于 0 |

结构化过滤器支持：

- 协议：TCP、UDP、ICMP/ICMPv6
- 源和目的 IPv4/IPv6 CIDR 列表
- 源和目的端口或闭区间列表
- 每类列表最多 16 项；语义为列表内 OR、不同字段之间 AND

任意非空 `bpfFilter` 在 `auto` 模式下选择 libpcap；`captureMode=ebpf` 与 `bpfFilter` 同时出现时直接校验失败。结构化过滤器可以单独用于两种模式。eBPF 不假装兼容任意 cBPF 语法。同理，`ebpf` 模式遇到完整包、超过 2048 的 `snapLen` 或非默认接口时直接报错，只有 `auto` 才回退。包速率和字节速率限制同时生效，任一 token bucket 耗尽即丢弃该包并分别计数。

同一工作负载存在多个策略时，创建时间最早的策略持有抓包；较新的策略报告 `Conflict`，避免重复采集。删除持有策略后，次早策略可被 reconcile。

### CaptureSession

`CaptureSession` 是 namespaced CRD，由 Controller 为一个实际 Pod 创建。主要状态：

- `policyRef`、`podUID`、`podName`、`nodeName`、`agentName`
- `phase`：`Pending`、`Running`、`Degraded`、`Completed`、`Failed`
- `sessionID`：Pod 抓包生命周期的 UUID
- `generation`：每次重新建立采集流时递增
- `captureMode`：实际使用的 `ebpf` 或 `libpcap`
- `fallbackReason`、可读错误和 Kubernetes conditions
- 收包、写库、内核/队列丢弃计数及最后统计时间

Pod 删除时 Session 变为 `Completed`。工作负载滚动更新产生新 Pod 时创建新 Session。网络断连恢复或 CapturePolicy 采集配置变化时，复用 Session、递增 `generation` 并生成新的包序号序列；旧配置完全停止后才启动新代次，断连窗口明确标记为缺口，不补抓历史。

CRD 写权限只授予 Server ServiceAccount 和集群管理员。普通网页用户通过 Server API 间接操作，Server 在操作前执行授权检查。

## 8. Agent gRPC 协议

使用版本化 `api/agent/v1` protobuf：

### GetInfo

返回 Agent/协议版本、节点名、CPU 架构、内核版本、BTF 可用性、eBPF/libpcap 能力和权限检查结果。

### Capture

请求包含：

- `sessionID`、`generation`、Pod UID 和容器 ID
- 采集模式、接口、结构化过滤器和可选 `bpfFilter`
- `snapLen`、包/字节限速
- 本次流的唯一配置版本

返回服务端流，消息类型为：

- `Info`：实际模式、链路类型、宿主接口及能力信息
- `PacketBatch`：一组统一 `PacketEvent`
- `Stats`：采集、发送、限速、ring buffer 和进程丢弃计数

`PacketEvent` 字段：

- `sessionID`、`generation`、流内单调递增 `sequence`
- `timestampNs`：由 Agent 转换的 UTC Unix 纳秒时间
- `linkType`、`direction`
- `originalLength` 和 `capturedBytes`

Agent 每批最多 256 包或等待 10ms，Stats 每 5 秒发送一次。gRPC/HTTP2 提供流控；Agent 内部仍使用有界缓冲，不能因 Server 变慢无限积压。

取消 RPC 必须停止该流的 eBPF attach 或 tcpdump 子进程。同一 Session 的新 generation 到达时，Agent 先停止并回收旧 generation，再启用新采集，避免重连期间双份写入。Agent 关闭时取消全部流，并在 10 秒上限内完成清理。

## 9. eBPF 采集实现

### 基线和构建

- Linux 5.8+，内核提供 BTF。
- Linux amd64 和 arm64。
- 使用 `cilium/ebpf`、`bpf2go` 和 CO-RE。
- 生成的 BPF 对象和 Go bindings 提交仓库，普通用户构建不依赖 Clang。
- BPF C 源码、生成对象及工具链版本纳入可复现构建检查。

### 目标接口发现

1. Server 从目标 Pod 选择一个 Running 容器并传入完整容器 ID。
2. Agent 通过 hostPID 下的 `/proc` 和完整 cgroup 容器 ID 定位进程，避免前缀误匹配。
3. 在目标网络命名空间中读取接口及 peer ifindex，定位宿主侧 veth 或 netkit 接口。
4. 找不到接口时，`auto` 回退 libpcap，`ebpf` 返回明确错误。

hostNetwork Pod 没有独立的按 Pod 网络边界，两种模式均返回 `Unsupported`，不能退化为抓取整个节点。

### TC attach 和过滤

- 在宿主接口双向挂载 TC 程序，捕获每个方向的包一次。
- 使用共享 `clsact`，KubeCAP 只管理带自有标识的 filter，不替换 CNI 或其他程序的 filter。
- 每个会话使用独立 map 配置和统计；filter key 包含会话和代次。
- 程序按结构化字段过滤并执行包/字节 token bucket 限速。
- ring buffer 事件包含会话键、代次、方向、ifindex、单调时钟、原始长度、截断长度和包字节。
- eBPF 最大 `snapLen` 为 2048；更大值、完整包或非默认接口在 `auto` 下使用 libpcap。
- ring buffer 读取落后时记录丢失数，不在内核中无界排队。

### 时间与清理

BPF 使用 `bpf_ktime_get_ns`。Agent 定期成对读取 `CLOCK_MONOTONIC` 和 `CLOCK_REALTIME`，将事件转换为 UTC 时间；校准时钟变化会产生 Session condition，防止静默错误排序。

正常停止时删除对应 TC filter 并释放 map。Pod 网卡消失会结束该代采集。Agent 重启时识别并清理上次异常退出遗留的 KubeCAP filter，然后接受新会话。

## 10. libpcap 回退

回退路径使用 Agent 镜像内的 `nsenter` 和 `tcpdump`：

- 根据目标 PID 进入网络命名空间，在业务容器之外运行抓包工具。
- 参数通过 `exec.Command` 逐项传递，不经过 shell。
- tcpdump 输出 PCAP，Agent 读取后转换成同样的 `PacketEvent`。
- libpcap 模式方向字段可为 `unknown`，PCAP 导出使用实际链路类型。
- tcpdump 非法过滤器、权限失败、目标命名空间消失和异常退出均返回可操作错误。
- 子进程 stderr 只保留有界诊断文本，不计入 PCAP 数据，不无限占用内存。

## 11. Server 采集、解析与背压

### 队列和写入

- 每 Session 有界队列默认 10000 包。
- 队列满时丢弃新包并增加 `ingestDropped`，同时把 Session 标记为 `Degraded`。
- ClickHouse 每批最多 5000 条或等待 500ms。
- `storeRaw=true` 时，原始表和元数据表均写成功后才向实时客户端广播。
- ClickHouse 故障时使用相同有界队列；不能无限重试或占用内存。
- 重连产生新 generation，不重放已断开的 gRPC 流。

### 基础协议解析

使用 gopacket 和独立解析器生成：

- 通用包字段、层级列表、摘要和详情 JSON
- Ethernet、IPv4/IPv6、TCP、UDP、ICMP/ICMPv6
- UDP/TCP DNS 查询与响应
- HTTP/1.1 请求与响应

单个包无法解析应用层时仍保存网络字段和 `parseError`，不丢弃整条记录。

### TCP 重组

- 处理乱序、重传、连接建立/半关闭和空闲超时。
- 每连接最大缓存 1MiB，空闲 2 分钟回收。
- Server 全局重组内存上限 512MiB。
- 超限连接停止应用层解析并记录原因，基础包继续保存。
- DNS 和 HTTP/1.1 消息保存关联包序号；请求/响应使用稳定消息序号关联。

## 12. ClickHouse 模型

所有表按天分区，使用 UTC `DateTime64(9)`。默认元数据 TTL 为 7 天，原始字节 TTL 为 24 小时，可由 Helm 配置。

### packets

主要字段：

- `eventTime`、`eventDate`
- `sessionID`、`generation`、`sequence`
- `namespace`、`workloadKind`、`workloadName`
- `podName`、`podUID`、`nodeName`
- `linkType`、`direction`
- `originalLength`、`capturedLength`
- `ipVersion`、`srcIP`、`dstIP`
- `srcPort`、`dstPort`、`transportProtocol`、`tcpFlags`
- `layers`、`summary`、`detailsJSON`、`parseError`

IP 使用规范化的字符串列，端口和 TCP flags 使用可空数值列。排序键以 `(sessionID, generation, sequence)` 保证流内唯一，同时保留 namespace/Pod 查询索引。

### packet_payloads

包含 `eventTime`、`sessionID`、`generation`、`sequence`、`linkType` 和 `rawPacket`。`storeRaw=false` 时不写入；`linkType` 按包保留，因为不同 generation 可能使用不同采集模式。

### protocol_messages

包含：

- `messageTimestamp`、`sessionID`、`generation`、`flowID`、`messageSequence`
- `protocol`、`direction`、`requestMessageSequence`
- HTTP method、target、status、header 详情和耗时
- DNS query、type、response code、answer 详情和耗时
- `detailsJSON` 和关联包序号数组

排序键为 `(sessionID, generation, flowID, messageSequence)`；请求/响应关联字段可以跨消息查询，但不参与唯一标识。

### 一致性与重试

写入重试必须复用相同业务主键，不生成新消息 ID。表采用适合按业务主键去重的 `ReplacingMergeTree`；详情和导出查询使用确定性去重，实时客户端也以 `(sessionID, generation, sequence)` 去重。不能依赖 ClickHouse 多表事务提供跨表原子性。

### PCAP 导出

- 针对单个 Session 和必填时间范围，可选指定 generation。
- 按 generation、sequence 和原始时间确定性排序，跳过并报告缺失原始字节。
- 根据每个 generation 的链路类型重新编码 PCAP；所选范围存在多种链路类型时返回 `409 Conflict`，调用方必须缩小时间范围或选择单个 generation，不能强行合并。
- `storeRaw=false` 或所选范围没有任何原始字节时禁用导出；部分缺失时允许导出但必须在响应摘要和 UI 中报告缺口。
- `snapLen` 截断后的导出仍保留原始包长，并在 UI 明确标记不是完整载荷。
- 导出先执行有界覆盖检查，再在流式响应 header 中返回缺失包数和是否截断；不在 Server 内存中构造完整文件，也不把摘要追加到 PCAP 文件体中。

## 13. HTTP、WebSocket 与网页

### API 边界

主要 API：

- `POST /api/v1/auth/token`、`POST /api/v1/logout`
- `GET /api/v1/workloads?namespace=...`
- `GET/POST /api/v1/policies`、`PUT/DELETE /api/v1/policies/{name}`
- `GET /api/v1/sessions?namespace=...`
- `GET /api/v1/packets`、`GET /api/v1/packets/{id}`
- `GET /api/v1/protocol-messages`
- `GET /api/v1/export.pcap`
- `GET /api/v1/live` WebSocket 升级

包查询必须包含 namespace，并支持 Session、时间范围、工作负载、Pod、协议、源/目的 IP、端口和摘要文本过滤。默认返回最近 15 分钟，单页默认 200、最大 1000 条，使用游标分页。所有条件通过参数化查询构造，不接受任意 SQL。

WebSocket 每个客户端使用有界队列。消费过慢时丢弃实时事件并发送带最后确认序号的 `gap` 通知；客户端随后通过 HTTP 补查。暂停网页视图不会暂停抓包或写库。

### 三栏分析器

- 包列表：虚拟滚动，时间、源/目的、协议、长度和摘要。
- 协议详情：统一树形字段模型，与具体协议解析器解耦。
- 十六进制：offset、hex、ASCII，支持字段和字节区域联动。
- 实时跟随、暂停、恢复、缺口提示和 Session 状态。
- DNS 和 HTTP/1.1 请求/响应关联。
- 结构化过滤器，不提供 Wireshark 显示过滤器兼容层。

前端使用 React + TypeScript。构建产物由 Server 通过 `go:embed` 托管，API 与 UI 同源，减少跨域和独立前端部署复杂度。

## 14. 认证与授权

### Kubernetes Token 登录

1. 浏览器通过请求体提交 Token，不放入 URL 或 localStorage。
2. Server 调用 Kubernetes `TokenReview`。
3. 验证成功后生成密码学随机 opaque session ID，原始 Token 不持久化、不写入日志。
4. Cookie 设置 `HttpOnly`、`SameSite=Strict`；Ingress 必须同时设置 `Secure`。
5. 会话有效期上限为 8 小时。Kubernetes v0.34.1 的 TokenReviewStatus 不提供 Token 到期时间，因此会话无法自动感知更早的 Token 过期或吊销；需要更强约束时必须缩短会话时长或引入额外身份过期来源。
6. 会话只保存在单副本 Server 内存中，重启后重新登录。

port-forward 仅绑定 localhost，可使用 HTTP。Ingress 必须配置 TLS，且认证接口、变更操作和导出均校验 Origin/CSRF。审计日志记录用户、namespace、策略变更、登录失败和导出，不记录 Token 或载荷。

### SubjectAccessReview

Server ServiceAccount 使用标准 delegated authentication 权限执行 TokenReview 和 SubjectAccessReview。每次敏感操作按用户身份和 namespace 检查：

| 自定义 RBAC verb | 资源 | 能力 |
| --- | --- | --- |
| `capture` | core `pods` | 创建、修改、停止抓包策略 |
| `viewtraffic` | core `pods` | 查看元数据、包列表和协议详情 |
| `viewpayload` | core `pods` | 查看原始字节和导出 PCAP |

工作负载列表还需要对应的 `get/list` Deployments、StatefulSets 权限。所有查询、WebSocket 和导出都在服务端强制加入已授权 namespace；授权缓存最多 30 秒，失败默认拒绝。

`viewtraffic` 返回的协议详情默认脱敏：隐藏 HTTP query string、Authorization、Cookie 和其他标记为敏感的 header 值。完整 header、HTTP target 和原始字节需要 `viewpayload`；数据库可以保存完整值，但 API 必须在序列化响应前按权限过滤。通用 `summary` 永远不包含这些敏感值，避免通过列表或摘要搜索绕过脱敏。

后续 TLS 子项目必须新增独立 `viewplaintext` 权限，默认关闭明文采集；该能力不在子项目 A 实现。

## 15. Agent 权限和部署安全

默认 Agent 安全上下文包含：

- `hostPID: true`
- `SYS_ADMIN`、`SYS_PTRACE`、`NET_RAW`、`NET_ADMIN`
- `BPF`、`PERFMON`、`SYS_RESOURCE`、`IPC_LOCK`
- 允许所需 `setns`、BPF 和 perf 系统调用的 seccomp 配置

不挂载宿主机根文件系统。对 AppArmor、SELinux 或锁定内核导致的能力不足，提供显式 `agent.privileged=true` 兼容选项；安装输出必须显示权限警告。`auto` 模式可在 eBPF 权限不足时回退 libpcap，但 libpcap 自身权限不足仍报错。

Server–Agent 使用 Helm 管理的 CA、服务端和客户端证书，私钥存于 Kubernetes Secret。证书使用固定 URI SAN 标识组件身份，而不是把动态 Agent Pod IP 写入证书：Server 验证 Agent URI，Agent 验证 Server URI，并分别验证 CA 链。Chart 默认复用已有 CA Secret，避免每次 upgrade 无意轮换；证书续期保留同一 CA 并滚动重启，CA 轮换先下发包含新旧 CA 的信任包，再切换证书和滚动重启。NetworkPolicy 默认只允许 Server 访问 Agent gRPC 端口，Web 服务不直接暴露 Agent。

只允许加载嵌入 Agent 二进制的仓库构建 BPF 对象，用户不能提交任意 BPF 字节码；镜像签名和供应链校验属于发布流程，不在运行时动态下载 BPF 对象。原始 HTTP 流量可能包含凭据，因此原始字节使用独立权限和 24 小时默认 TTL。

## 16. 错误处理和可观测性

### 用户可见错误

以下情况必须映射为明确 Session condition 或 API 错误：

- 工作负载、Pod 或 Running 容器不存在
- 节点没有 Ready Agent 或版本不兼容
- BTF、内核、CPU 架构或 eBPF 权限不满足
- 无法识别宿主接口、hostNetwork 不支持
- TC attach 冲突、ring buffer 丢包
- 非法结构化过滤器或 bpfFilter
- 目标网络命名空间消失、tcpdump 异常退出
- ClickHouse 不可用、队列满、写入失败
- Token 无效/过期、namespace 越权、payload 权限不足

错误信息包含下一步处理建议，但不泄露 Token、证书私钥或其他 namespace 数据。

### 重试和关闭

- Agent 连接采用带抖动的指数退避，避免重连风暴。
- 目标 Pod 正常消失记为 `Completed`，不作为故障反复重试。
- ClickHouse 重试受队列容量限制，超过容量按规则丢包。
- Server 关闭时停止接收新请求，并在 10 秒内刷新已有批次；未写入数据记为丢失。
- Agent 关闭时取消流并清理 TC filter/tcpdump。

### Prometheus 指标

- 活动策略和 Session、按模式分布
- 收包、写库、限速丢弃、ring buffer 丢失、队列丢弃
- 每 Session 队列长度、ClickHouse 批次大小和写库延迟
- Agent 重连、fallback 原因、tcpdump 异常退出
- TCP 重组内存和超限连接
- WebSocket 客户端队列及丢帧
- TokenReview/SAR 拒绝数

## 17. 测试策略

### 单元测试

- golden PCAP：Ethernet、IPv4/IPv6、TCP、UDP、ICMP、DNS、HTTP/1.1
- TCP 乱序、重传、半关闭、空闲回收和内存上限
- 工作负载/Pod/ownerReference 解析和冲突策略
- 结构化过滤验证、模式选择和回退决策
- Token 会话、SAR 授权、namespace 查询约束和 CSRF
- ClickHouse 查询构造、游标分页、去重和 PCAP 重建
- TC filter 标识和异常重启清理逻辑

### 前端测试

- React 组件测试：虚拟列表、协议树、hex 联动和过滤
- Playwright：登录、创建策略、实时包查看、暂停/恢复、导出
- WebSocket 断连和 gap 后历史补查
- 无 `viewpayload` 用户不能访问原始字节或导出

### 集成测试

- 假 Agent 向真实 Server 发送统一事件
- 真实 ClickHouse 验证 migration、批量写入、重试去重、TTL 和查询
- gRPC 取消、背压、Server/Agent 重启和 generation 递增
- TokenReview/SAR 使用 fake Kubernetes API 验证允许和拒绝路径
- 任意过滤器文本不能造成 shell 或 SQL 注入

### Kind 端到端测试

- 部署无 shell 的静态 Go HTTP 工作负载和 StatefulSet。
- 产生 HTTP、DNS、TCP、UDP 流量。
- 分别运行 eBPF 和 libpcap，验证预期流量和协议详情。
- 滚动更新 Deployment，验证新 Pod 自动建立 Session。
- 删除 Pod/Agent，验证状态、重连、数据缺口和 TC 清理。
- 导出 PCAP 并用 tcpdump/Wireshark 兼容工具验证可读取。
- 使用两个不同 RBAC 用户验证 namespace 隔离。
- 验证 HTTPS Ingress 和 localhost port-forward 两种入口。

### 构建矩阵

- CLI：macOS、Linux、Windows 的构建和基础命令测试。
- Server/Agent：Linux amd64、arm64 镜像。
- BPF：amd64、arm64 生成对象一致性检查。
- 在声明支持的 Linux 5.8+ BTF 内核矩阵中验证加载；仅在当前 Kind 主机验证不足以声称整个矩阵通过。

## 18. 性能和容量验收

基准环境必须在测试报告中记录节点规格、内核、CNI、ClickHouse 配置和架构。

在 3 个 Linux 节点、10 个持续 Session、聚合 5000 packets/s、平均包长约 1KiB 的条件下运行 30 分钟：

- 正常负载不出现 KubeCAP 内部队列丢包。
- 实时页面端到端延迟 p95 不超过 2 秒。
- 单副本 Server 内存不超过 2GiB且不持续增长。
- 原始包、协议消息和导出内容在允许截断范围内一致。
- 所有内核或读取器丢弃都有准确计数和 UI 提示。

另以高于验收目标的负载验证背压；允许丢包，但不允许无界内存、失控重试或静默缺口。

## 19. 子项目 A 完成标准

只有以下流程全部通过，子项目 A 才算完成：

1. 使用 Helm 或 CLI 安装并连接 ClickHouse。
2. `kubecap web` 和 `kubectl cap web` 均能打开 localhost 页面。
3. 用户能用 Kubernetes Token 登录并为示例 Deployment 创建持续策略。
4. 默认 eBPF 能抓取流量；强制 libpcap 也能完成同样闭环。
5. 网页展示实时包、协议树、hex、DNS/HTTP 关联及状态。
6. 滚动更新后新 Pod 自动被抓取。
7. 单 Session PCAP 导出可被 Wireshark 打开，截断和缺口有明确提示。
8. HTTPS Ingress 下两个 RBAC 用户只能访问授权 namespace。
9. 无 `viewpayload` 的用户无法查看原始字节或导出。
10. 自动化测试、构建矩阵和性能报告真实通过，不用计划或推断替代验证。

## 20. 参考

- Kubeshark README：<https://github.com/kubeshark/kubeshark>
- Kubeshark TLS Decryption：<https://docs.kubeshark.com/en/encrypted_traffic/>
- Kubeshark Helm values：<https://github.com/kubeshark/kubeshark/blob/master/helm-chart/values.yaml>
- Kubeshark Worker DaemonSet：<https://github.com/kubeshark/kubeshark/blob/master/helm-chart/templates/09-worker-daemon-set.yaml>

Kubeshark 仅作为能力和架构对照。子项目 A 采用独立实现，不假定其内部协议解析或 TLS 模块可直接复用。
