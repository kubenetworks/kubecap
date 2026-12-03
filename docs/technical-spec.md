---
title: KubeCAP 当前实现技术规格
date: 2026-12-03
status: 当前实现（as-built）技术规格
scope: A
source_baseline: f8d7130aa06992aaac88fc354b26e165d039bf8f
verification_baseline: GitHub Actions run 46926038596（3d9b72efbed8ff47ac3083ba70bb202941e4ba82）；最终审查 7a6917063b696cf037037848917935a2537f9401；最终性能证据见第 10 章
---

# KubeCAP 当前实现技术规格

本文是 KubeCAP 子项目 A 的**唯一权威 as-built 技术规格总规范**，描述 `f8d7130aa06992aaac88fc354b26e165d039bf8f` 对应源码的实际行为、已验证证据和未消除的限制。需要实现级细节时，继续阅读 [20 个分模块与分生命周期分册](./technical-spec/README.md)。较早的[已批准设计](./superpowers/specs/2026-11-30-ebpf-capture-platform-design.md)只保留为设计动机与历史背景；两者冲突时以本文及当前源码为准，不从旧设计反推实现。

## 0. 阅读约定与证据基线

- **MUST（必须）**：当前实现已经强制执行的不变量，或部署者为安全运行必须满足的外部前置条件。
- **SHOULD（应当）**：当前实现通常采用的行为，或运维上的强烈建议；偏离时必须有明确理由。
- **MAY（可以）**：当前实现明确支持的可选行为。
- **当前行为**：源码现在实际执行的逻辑，不表示它是永久契约。
- **明确限制**：当前不能提供的能力或较弱的保证，集中列于第 11 章；不得解释为已修复。
- **后续工作**：需要另行修改、评审和验证的项目，不属于当前完成声明。

“收到”“发送”“写入”“发布”分别对应不同观测点，不能互换。`PASS` 仅用于明确列出的执行证据；未执行项目记为 **NOT VERIFIED**，不以代码审查或另一个环境的结果替代。

| 基线 | 内容与边界 |
| --- | --- |
| 产品行为源码 | 产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`；当前 CI 的 `3d9b72efbed8ff47ac3083ba70bb202941e4ba82` 在其后增加文档，并仅调整一个测试等待条件，未改变产品行为。文件路径均相对仓库根目录。 |
| 产品最终审查 | `7a6917063b696cf037037848917935a2537f9401` 的范围审查为 READY；其后提交增加 CI 和 ClickHouse 测试 readiness、文档，并调整一个测试等待条件，不能倒写成对全部支持矩阵的批准。 |
| 当前 CI 证据 | GitHub Actions [run 46926038596](https://github.com/kubenetworks/kubecap/actions/runs/46926038596) 在 `3d9b72efbed8ff47ac3083ba70bb202941e4ba82` 成功完成，四个 job 全部成功；关联 [PR #2](https://github.com/kubenetworks/kubecap/pull/2)。 |
| 性能证据 | 第 10 章采用最终保存的 acceptance/overload 结果，不采用较早修复报告中的数值；这些是独立手工 Kind 运行，不是上述 CI job。 |
| 完成度 | 产品审查 READY、CI 成功及性能运行成功均不等于子项目 A 的全部完成条件已满足。内核矩阵、Wireshark 和真实卸载仍有未执行项。 |

# 1. 目的、背景、目标与范围

## 1.1 目的与背景

KubeCAP 将 Kubernetes 工作负载的持续抓包、协议分析、历史查询和 PCAP 导出组成一个闭环。Server 根据 `CapturePolicy` 跟踪 Deployment/StatefulSet 的 Pod，在 Pod 所在节点调用 Agent；Agent 默认优先使用 TC/eBPF，也可使用 netns 中的 tcpdump/libpcap；Server 解码并写入 ClickHouse，浏览器通过 REST/WebSocket 分析已持久化确认的数据。

系统面向持续观测，不是一次性本机抓包命令。新 Pod UID 必须获得新 `CaptureSession`，同一 Pod 的配置变化或断流重连必须推进 capture generation，防止把旧身份与新流量混写。

## 1.2 目标

1. 不修改业务 Deployment/StatefulSet，不向业务容器上传工具，不依赖业务容器 shell。
2. 持续覆盖匹配 Pod，并在滚动更新、重建和 Agent 替换后按身份与代次恢复。
3. `auto` 优先 eBPF，在严格限定的前置能力失败时回退 libpcap；显式 `ebpf` 不静默降级。
4. 提供包列表、协议字段、原始字节、DNS/HTTP 消息关联、实时流和历史查询。
5. 在授权范围内导出 classic PCAP，显式报告 raw 缺口与截断。
6. 支持 loopback port-forward 与 HTTPS Ingress；认证、namespace 隔离、payload 访问和导出均由 Server 强制授权。
7. 对 Agent、ingestion、live 和重组设置有界资源，在过载与依赖故障时暴露损失而非宣称无损。

## 1.3 非目标

- 不完整复刻 Wireshark，不兼容 Wireshark 显示过滤器语法，也不宣称已经由 Wireshark 验证。
- 不在 A 中提供 TLS 明文解密、uprobe/uretprobe 或业务进程注入。
- 不支持 hostNetwork 目标 Pod 的按 Pod 隔离，不支持 Windows 节点或非 Linux Agent。
- 不提供全集群默认无差别抓包、任意 BPF 字节码加载、任意 SQL 或 shell 执行接口。
- 不提供 Server 多副本 HA、跨副本实时广播、跨集群存储或 ClickHouse 以外的数据包数据库。
- 不保证 raw 与 metadata 同寿命；raw 默认先于 metadata 过期。

## 1.4 A/B/C/D 边界

| 子项目 | 当前边界 |
| --- | --- |
| A：持续采集与原生分析 | 本文范围：TC/eBPF、libpcap 回退、CRD/Controller、DaemonSet Agent、单副本 Server、ClickHouse、认证授权、React 分析器、基础 TCP 重组、HTTP/1.x、DNS 和 PCAP。 |
| B：OpenSSL、BoringSSL、Node TLS | 未实现；库识别、Build ID、符号/偏移和 Node 版本矩阵需要独立规格。 |
| C：Go `crypto/tls` | 未实现；Go 版本、寄存器 ABI、stripped 二进制、内联及架构矩阵需要独立规格。 |
| D：Java TLS | 未实现；必须先做独立 PoC，不通过隐式 JVM Agent 注入扩大能力。 |

## 1.5 支持目标矩阵

“支持”表示代码路径和部署模型存在；“已验证”只表示有相应执行证据。

| 维度 | 当前支持/行为 | 验证边界 |
| --- | --- | --- |
| 工作负载 | 同 namespace 的 Deployment、StatefulSet；通过 controlling ownerReference 解析 Pod。 | 三节点 Kind functional/security 已覆盖两者。 |
| Pod | 已调度、未删除、有 UID 且 owner 匹配；启动还要求至少一个 Running 普通容器及完整 ContainerID。 | 未调度、未 Ready/无 Running 容器会等待。 |
| hostNetwork 目标 | 两种采集模式均拒绝，Session `Failed/HostNetworkUnsupported`。 | 不允许退化为整节点抓包。Agent 自身则必须使用 hostNetwork。 |
| 节点/Agent | Linux only；Agent DaemonSet 与目标同节点。 | Windows、非 Linux Agent 不支持。 |
| eBPF 基线 | 声明基线为 Linux 5.8+、BTF `/sys/kernel/btf/vmlinux`，生成 amd64/arm64 CO-RE 对象。 | 最终性能环境为 arm64 Linux 6.8；当前 CI 另有默认 Kind 通过，但没有匹配并验证 5.8/5.15/6.1/6.6 × amd64/arm64 八行的证据，八行均 NOT VERIFIED。 |
| libpcap | Agent 镜像含 `tcpdump`、`nsenter`、`ip`；需要进入目标 netns 的权限。 | GetInfo 只检查二进制存在，不等于端到端可用。 |
| 链路/协议 | Ethernet、Linux cooked v1；IPv4/IPv6、TCP、UDP、ICMP/ICMPv6、UDP/TCP DNS、HTTP/1.0/1.1。 | 不支持以 SLL2 作为 libpcap `any` 输出；强制使用 LINUX_SLL。 |
| 存储 | ClickHouse native TCP；Chart demo 使用 25.8。 | 真容器 integration 在 CI 使用 25.8；其他版本未形成支持矩阵。 |
| Server | 固定单副本，Chart 拒绝其他 replicas。 | 无 HA 声明。 |

# 2. 需求、角色与完整用户旅程

## 2.1 可追踪需求

| ID | 当前需求 |
| --- | --- |
| R-01 | 用 Helm 或内嵌同一 Chart 的 CLI 安装、查看状态和卸载。 |
| R-02 | 以 Kubernetes bearer token 登录，使用 opaque cookie session 和 CSRF。 |
| R-03 | 为 Deployment/StatefulSet 创建、更新、列出和删除 CapturePolicy。 |
| R-04 | 最老策略独占同一工作负载，支持冲突可见与删除后的接管。 |
| R-05 | 每 Pod UID 一个 Session；配置变化/重连推进 generation；禁止双引擎并行。 |
| R-06 | eBPF TC 与 libpcap 产出统一 PacketEvent，支持结构化过滤和双 token bucket。 |
| R-07 | 有界 ingestion，ClickHouse 成功后才 publish，所有未确认输入进入损失核算。 |
| R-08 | 保存 packet/raw/message，按业务键确定性去重并支持历史过滤。 |
| R-09 | 实时 WebSocket 有界排队、gap 通知及浏览器 HTTP reconciliation。 |
| R-10 | 协议详情、hex、DNS/HTTP 关联、暂停/恢复和 PCAP 导出。 |
| R-11 | 所有流量接口按 namespace 做 SAR；payload 与导出使用独立权限。 |
| R-12 | mTLS 固定 URI 身份、leaf 续期、分阶段 CA rotation。 |
| R-13 | readiness、已接入生产路径的指标、审计和明确错误支持故障诊断；仅声明但未接线的指标不计入运维证据。 |
| R-14 | 正常负载性能门限、过载有界降级和恢复均有可重复 harness。 |

## 2.2 角色

| 角色 | 职责/权限 |
| --- | --- |
| 平台管理员 | 准备节点 seccomp、配置 ClickHouse/Ingress、安装升级卸载、保护平台 Secret 与 PVC。 |
| 抓包操作者 | 在目标 namespace 拥有 core `pods` 自定义 verb `capture`；通过 API/CLI 管理策略。 |
| 流量分析者 | 拥有 `viewtraffic`；查看脱敏流量、Session 和 live。 |
| Payload 分析者 | 另拥有 `viewpayload`；查看完整详情/raw 并导出。它不隐含 `viewtraffic`。 |
| Server ServiceAccount | 执行 TokenReview/SAR、读取工作负载/Pod、调和 CRD、管理平台 TLS 与 rollout。 |
| Agent | 仅提供 mTLS gRPC 采集，不访问 Kubernetes API，不持有自动挂载的 ServiceAccount token。 |
| ClickHouse 管理员 | 管理外部数据库、凭据、容量及保留数据；demo 数据库不等于生产托管。 |

## 2.3 CLI 命令面

`cmd/kubecap` 与 `cmd/kubectl-cap` 共用 `internal/cli`；后者安装为 `kubectl-cap` 后可执行 `kubectl cap`。Cobra 另提供 `help`、`completion`。

公共参数为 `--release=kubecap`、`--platform-namespace=kubecap-system`、`-n/--namespace=kubecap-system`，以及 client-go 的 `--kubeconfig,--context,--cluster,--user,--as,--as-uid,--as-group,--cache-dir,--certificate-authority,--client-certificate,--client-key,--disable-compression,--insecure-skip-tls-verify,--request-timeout,--tls-server-name,--token`。非 policy 命令的 `-s/--server` 是 Kubernetes API server。

| 命令 | 私有参数与完整行为 |
| --- | --- |
| `kubecap install` | `--set` 可重复、`--wait=true`、`--timeout=5m`；内嵌 Chart。Helm Get 成功则 Upgrade；仅 `driver.ErrReleaseNotFound` 进入 Install+CreateNamespace；其他 release inspection 错误直接中止，不落入 Install。无 CLI `-f/--values`。 |
| `kubecap status` | 输出 release 的 NAME/NAMESPACE/STATUS/REVISION/CHART。 |
| `kubecap web` | `--port=0`；只绑定 `127.0.0.1`，打印 URL，调用平台浏览器打开器并等待结束。 |
| `kubecap policy list` | 登录后 GET policies，缩进输出 JSON。 |
| `kubecap policy apply -f FILE` | 严格要求 YAML/JSON 的 `apiVersion=kubecap.io/v1alpha1`、`kind=CapturePolicy`、name/namespace；先 POST，任何 409 再 PUT；成功状态为 201/200。 |
| `kubecap policy delete NAME` | 恰好一个名称，DELETE 后要求 204。 |
| `kubecap uninstall` | `--yes=false` 必须显式确认、`--timeout=5m`；Helm Uninstall Wait=true 成功后才删除两个 KubeCAP CRD。 |

`policy` 子树的 `--server` 改为 KubeCAP Server URL。其登录 bearer token **只**来自 `--token-file` 或 `KUBECAP_TOKEN`，文件优先并 trim；公共 `--token` 不会自动成为 KubeCAP 登录 token。无 direct `--server` 时，policy 在 `--platform-namespace` 建临时 loopback forward；目标 namespace 始终由 policy 的 `--namespace` 或文件提供。

CLI policy 每次操作登录一次，以 cookie jar 维持会话；非 GET 自动带实际 Origin，后续 mutation 带 CSRF；结束用独立 10 秒 context best-effort logout。HTTP client 总超时 10 秒、响应上限 2 MiB。direct URL 只允许 http/https、有 host、无 userinfo；`--certificate-authority` 同时用于 Kubernetes 与 direct HTTPS roots。对 HTTP 数值 loopback URL，如果 Server 因可信 Ingress 配置返回 Secure cookies，CLI 会专门补发 `kubecap_session/kubecap_csrf`，避免 Go cookie jar 在 HTTP 上丢弃它们。

`install/status/web/uninstall` 中显式 `--platform-namespace` 优先，未显式设置时历史 `--namespace` 作为 platform alias；policy 的 `--namespace` 永远是目标 namespace。`policy apply` 只有显式传 namespace 才覆盖/核对文件；list/delete 未传时继承公共默认 `kubecap-system`，平台与目标分离时必须显式指定目标。

### CLI 安装到卸载旅程

1. 管理员选定 kubeconfig/context，在每个合格节点安装 `charts/kubecap/files/kubecap-agent-seccomp.json` 到 `/var/lib/kubelet/seccomp/kubecap/kubecap-agent.json`。
2. 外部生产 ClickHouse 使用 `kubecap install --set clickhouse.dsn=tcp://clickhouse.database.svc:9000/kubecap`；体验环境 MAY 使用 `--set clickhouse.embedded.enabled=true`。
3. `install` 对 `agent.privileged=true` 和 embedded demo 打警告；`status` 检查 release。
4. 操作者准备具有 `capture` 的 Kubernetes 身份，执行 `policy apply`；分析者用 `kubecap web` 或 `kubectl cap web` 打开页面。
5. `policy list/delete` 通过相同 Server 授权路径，不绕过 SAR。
6. `uninstall --yes` 先删 release，再只删 `capturepolicies.kubecap.io` 和 `capturesessions.kubecap.io`；不删 ClickHouse 数据、StatefulSet PVC 或 namespace。standalone Helm 不执行额外 CRD 删除。

## 2.4 浏览器完整旅程

1. 用户从 port-forward 或 HTTPS Ingress 打开同源 SPA，在 Token login 输入 token；表单 await 本次登录尝试完成后，无论成功或失败都清空本地 token 输入，并非提交瞬间立即清空。
2. Server 验证 Origin、JSON 和限流，执行 TokenReview，返回 identity/groups/expiry/CSRF 并设置两个 cookie；浏览器不持久化 bearer token。
3. 用户输入 namespace 并点 **Apply filters**。namespace 是文本框，不是自动发现的下拉框；应用后 Sessions、workloads、policies 与 messages 开始刷新。
4. 在 PolicyForm 选择/输入工作负载，设置模式、过滤、限速、snapLen 和 storeRaw 后创建。当前 UI 不提供 policy 列表详情、编辑或删除，相关操作使用 CLI/Kubernetes。
5. 选择 Session；`All sessions (live off)` 不建 WebSocket。页面显示 phase、generation、实际 mode、Received/Written/Dropped、fallbackReason、Ready condition 和粘滞的 transportLossUnknown。
6. 历史 snapshot 与 live 包按业务键合并；可暂停显示、恢复、应用结构化过滤、查看协议树和 hex、查看消息及请求响应关联。
7. WebSocket 断连后自动重连并制造无 `ranges` 的 full-Session reconciliation；这条路径通过 HTTP 游标恢复，失败可重试。对 Hub 生成的 Gap，HTTP 恢复只是当前客户端意图：非空 `ranges` 的 Server/浏览器字段大小写不一致可能使单代或多代恢复错误地得到空结果，见第 11.2 节，不能视为已工作的保证。暂停只影响显示，不停止采集或写库。
8. 用户选择时间范围导出 PCAP；页面保存 missing/truncated 警告。无 `viewpayload` 时详情与导出说明权限不足。
9. logout 先使本地异步状态失效，再请求 Server；即使请求失败也保持本地登出。刷新页面或 Server 重启后需重新登录；固定 8 小时到期由 Server 强制，前端没有独立的到期倒计时。

# 3. 总体架构、信任边界与源码地图

## 3.1 控制面与数据面

```text
浏览器/CLI
  | HTTPS Ingress 或 loopback HTTP
  v
单副本 Server :8080
  |-- TokenReview / SubjectAccessReview ----> Kubernetes API
  |-- reconcile Policy/Session/Pod -----------> Kubernetes API
  |-- mTLS GetInfo/Capture/StopCapture -------> 同节点 Agent :9443
  |       Agent -> /proc + netns -> TC/eBPF 或 nsenter/tcpdump
  |       Agent -- Info / PacketBatch / Stats --> Server
  |-- packets/raw/messages ------------------> ClickHouse native :9000
  |-- 持久化成功后的 live event --------------> WebSocket
  |-- 历史查询 / PCAP export <---------------- ClickHouse
  `-- GET /metrics（独立 POD_IP:9090，无应用认证）
```

控制面包括 CLI、CRD、controller-runtime、TokenReview/SAR 和 TLS manager。数据面包括 Agent 引擎、gRPC 流、ingestion、协议解析、ClickHouse、live Hub 与导出。Agent 不连接 Kubernetes API；Server 通过 Kubernetes 发现 Agent PodIP，再连接其节点网络端口。

## 3.2 部署与监听器

| 组件 | 部署/监听 | 协议与边界 |
| --- | --- | --- |
| Server application | 单副本 Deployment，默认 `:8080`，唯一 flag `--listen`。 | 明文 HTTP，由 HTTPS Ingress 终止外部 TLS；`ReadHeaderTimeout=5s`、`IdleTimeout=90s`，无整体 Read/WriteTimeout。 |
| Server admin | `POD_IP:ADMIN_PORT`，默认 `:9090`。 | 仅 `GET /metrics`，明文、无认证；应用 8080 不暴露 `/metrics`。 |
| Agent | Linux DaemonSet，hostNetwork/hostPID，默认 `:9443`，唯一 flag `--listen`。 | mTLS gRPC，TLS>=1.2；无用户 Service。readiness/liveness 仅为 TCP socket 检查。 |
| Web Service | 默认 Service port 8080 到 Server。 | port-forward 选第一个 Service port 的 targetPort，只绑定数值 loopback。 |
| ClickHouse | 外部 native DSN，或 demo StatefulSet/headless Service。 | 默认 native 9000；demo PVC 20Gi、单副本、无 HA。集成容器另等待 HTTP 8123 `/ping`。 |
| Kubernetes/DNS | Server egress 按 Chart NetworkPolicy。 | API 常见 TCP 443/6443，DNS UDP/TCP 53；不是严格 apiserver IP allowlist。 |

Server 的 controller-runtime metrics/probes 均关闭，只使用自建应用与 admin listener。Chart 使用 `Recreate` 且强制 `server.replicas=1`。Agent mTLS Secret volume 非 optional；Server 的 TLS volume optional 是为先由启动进程创建 Secret，再等待挂载，不是允许无证书运行。

## 3.3 信任边界

1. **用户到 Server**：静态页可公开读取，但数据 API 由 opaque session、Origin/CSRF 和 SAR 保护；HTTP Service 不应直接暴露给不可信网络。
2. **Server 到 Kubernetes**：Server 使用自身 ServiceAccount，权限大于普通用户，因此必须在调用后端前用用户身份 fail-closed SAR。
3. **Server 到 Agent**：双向 CA/链/EKU 与精确 SPIFFE URI 验证；动态 Pod IP 不是证书身份。Agent 的 delegated-authorization 边界是**持有共享的固定 URI Server client credential**：Agent 不执行 Kubernetes TokenReview/SAR，也不把请求用户、namespace 或 Policy 与 `pod_uid/container_id` 做授权关联；Server 是唯一策略执行点。该 client credential 泄露会使持有者可冒用 Server 身份调用 Agent，在其主机权限允许范围内跨目标 namespace 采集，而不是只影响原用户所在 namespace。
4. **Agent 到主机**：root、hostPID、hostNetwork 及 capabilities 跨越容器边界；seccomp 是必须预装的额外约束。
5. **Server 到 ClickHouse**：数据库中可能含完整 target、headers 和 raw payload；DSN/Secret 与存储本身属于敏感边界。
6. **Server 到浏览器**：live 永远脱敏；历史 full detail/raw 按 `viewpayload` 分流；导出单独授权并有 CSRF。
7. **指标边界**：同 namespace Pod 默认可访问 admin，故该 namespace 是可信 scrape 域；不应把 admin 暴露到公网。

## 3.4 组件职责与依赖/源码地图

| 模块 | 责任 | 主要源码 |
| --- | --- | --- |
| 进程入口 | 配置、日志、信号、启动和有界关闭 | `cmd/kubecap-server`、`cmd/kubecap-agent` |
| CLI | Helm 生命周期、SPDY port-forward、策略 API 客户端 | `cmd/kubecap`、`cmd/kubectl-cap`、`internal/cli` |
| API 类型 | CRD Go 类型、defaults、workloadRef 更新守卫 | `api/kubecap/v1alpha1`、`charts/kubecap/crds` |
| Controller | Policy 冲突、owner 解析、Session/generation、Agent 选择 | `internal/controller` |
| Capture 公共层 | Engine/Event/Request、校验、模式、Go token bucket | `internal/capture`、`internal/captureconfig` |
| Target locator | 完整容器 ID 到 PID、netns、宿主 peer ifindex | `internal/agent/target` |
| eBPF | C 过滤/限速、CO-RE、maps、TC、ring、时钟和清理 | `internal/agent/ebpf` |
| libpcap | nsenter/tcpdump、BPF 表达式、PCAP 读取和 Stats | `internal/agent/libpcap` |
| Agent RPC | protobuf、Info/batch/Stats、generation 仲裁、Stop、mTLS | `api/agent/v1`、`internal/agent/rpc` |
| Agent client | 版本协商、mTLS、首 Info、包校验、重连停止句柄 | `internal/controller/agent_client.go` |
| Ingestion/live | 有界队列、批量、损失核算、持久化后发布、gap | `internal/ingest` |
| Protocol | 基础 decode、重组、HTTP/DNS、消息关联与预算 | `internal/protocol` |
| ClickHouse | schema/migrate、retry、canonical query、raw/export | `internal/storage/clickhouse` |
| Auth/API | Token session、SAR、脱敏、REST/WebSocket/PCAP | `internal/auth`、`internal/serverapi` |
| Web | React 状态、虚拟表、协议树、hex、恢复与导出 | `web/src`、`web/embed.go` |
| TLS | CA/leaf 签发、续期、分阶段 rotation 与 rollout | `internal/platformtls` |
| 运维 | Prometheus、audit、Chart、镜像、测试 harness | `internal/observability`、`charts/kubecap`、`build`、`tests/e2e` |

# 4. 模块设计与实际契约

## 4.1 Buildinfo、构建与 release 兼容性

- `internal/buildinfo.Version` 默认为 `dev`；`LinkedVersion()` 只返回链接值，不读 `KUBECAP_VERSION` 等环境变量。
- Server/Agent Dockerfile 要求非空 build arg `KUBECAP_VERSION`，以 `-ldflags -X` 注入；`make build-images` 从 Chart `appVersion`（当前 `0.1.0`）取同一值。`hack/release-version.sh` 拒绝空和 `dev`。
- Server 为 distroless static nonroot、CGO=0；Agent 为 Debian slim、CGO=0，安装 CA、tcpdump、util-linux、iproute2，并打包 amd64/arm64 BPF objects。
- Capture 前 `GetInfo` 比较真实二进制版本：完全相同字符串兼容；否则 trim 空白和可选 `v`，要求含 `.` 且 major 为数字，同 major 兼容，跨 major 返回 `AgentCompatibilityError`。`dev` 只与精确 `dev` 兼容。
- 这不是完整 SemVer 解析，不验证 minor/patch 内容或最低 minor；不兼容使 Session `Degraded/AgentIncompatible`，不是 Helm install 失败。

来源：`internal/buildinfo`、`build/Dockerfile.server`、`build/Dockerfile.agent`、`Makefile`、`internal/controller/agent_client.go`。

## 4.2 CapturePolicy API、默认值与校验

资源为 namespaced `kubecap.io/v1alpha1 CapturePolicy`，short name `kcap`，有 `/status`；`spec` 和 `workloadRef` 必填。status 只有标准 `conditions[]`。

| spec 字段 | 类型/默认 | Server/运行时规则 |
| --- | --- | --- |
| `workloadRef.kind/name` | 无默认 | 仅 Deployment/StatefulSet；name 非空；workloadRef 不可变。 |
| `captureMode` | `auto` | 允许 `auto`、`ebpf`、`libpcap`。 |
| `interface` | `any` | 空由 Go 默认化；非 any 只能 libpcap。 |
| `filter.protocols` | 空 | 每类 list 最多 16；大小写不敏感的 tcp/udp/icmp/icmp6。 |
| `filter.sourceCIDRs/destinationCIDRs` | 空 | 各最多 16；`netip.ParsePrefix`。 |
| `filter.sourcePorts/destinationPorts` | 空 | 各最多 16；闭区间 first/last，1..65535 且 first<=last。 |
| `bpfFilter` | 空 | 非空只能 libpcap；Server 不预编译语法或限制长度。 |
| `snapLen` | 指针 nil -> `2048` | 显式 0 保留并表示完整包；否则 64..MaxUint32；eBPF 只允许 64..2048。 |
| `storeRaw` | 指针 nil -> `true` | 显式 false 保留；只影响持久化，不影响 Agent 抓包。 |
| `maxPacketsPerSecond` | `1000` | Go defaults 将 0 视为未设置；运行请求必须非零，无最大值。 |
| `maxBytesPerSecond` | `1048576` | 同上，1 MiB/s，不是 unlimited。 |

过滤语义为列表内 OR、不同字段间 AND，空 list 不限制。`captureconfig.RequestFromPolicySpec` 要求 SnapLen 和 StoreRaw 指针均已默认化，否则返回 `policy defaults were not applied`；Server 和 Controller 都在转换前 ApplyDefaults。Server POST/PUT body 最大 1 MiB，以 `DisallowUnknownFields` 解码一个 JSON 值并拒绝尾随第二个值；正常 DTO 是只有 `metadata/spec` 的对象，但顶层 `null` 也能通过 Go 解码，随后进入路由的名称/namespace/spec 校验，而不是以 `invalid policy JSON` 拒绝。Create 只保留 name/namespace/spec，Update 保留原 metadata 并只替换 spec。Policy 名是 DNS1123 subdomain，namespace 是 DNS1123 label。**仅 POST** 合并 query/body namespace，二者同时非空且不同才返回 400；PUT 和 DELETE 从 query 选择 namespace，PUT 忽略 body metadata 对对象身份的影响并只替换 spec，body/query namespace 不同不是 PUT 校验错误，也不能借此改名或迁移对象。API 校验不要求先 GET 工作负载存在。

CRD CEL 强制 workloadRef 不可变、snapLen 为 0 或 >=64，并声明若干 schema defaults；直接 Kubernetes 写不具备 Server 的全部协议/CIDR/端口关系/模式组合/uint32 上限校验，错误可能延后到 Session `Failed/InvalidConfiguration`。

### CapturePolicy 示例

```yaml
apiVersion: kubecap.io/v1alpha1
kind: CapturePolicy
metadata:
  name: web-observe
  namespace: shop
spec:
  workloadRef:
    kind: Deployment
    name: web
  captureMode: auto
  interface: any
  filter:
    protocols: [tcp, udp]
    sourceCIDRs: [10.0.0.0/8]
    destinationCIDRs: [2001:db8::/32]
    sourcePorts:
      - first: 1024
        last: 65535
    destinationPorts:
      - first: 53
        last: 53
      - first: 8080
        last: 8080
  bpfFilter: ""
  snapLen: 2048
  storeRaw: true
  maxPacketsPerSecond: 1000
  maxBytesPerSecond: 1048576
```

来源：`api/kubecap/v1alpha1`、`internal/captureconfig/validation.go`、`internal/serverapi/policy_handlers.go`、`internal/capture/mode.go`。

## 4.3 CaptureSession API 与状态

`CaptureSession` 为 namespaced `kubecap.io/v1alpha1`，short name `kcs`，有 `/status`。spec 包含 `policyRef,podUID,podName,nodeName`；status 完整字段为：

| 字段 | 含义 |
| --- | --- |
| `phase` | 允许 `Pending`、`Running`、`Degraded`、`Completed`、`Failed`。 |
| `sessionID` | 一个 Pod 抓包生命周期的 UUID，禁止重用。 |
| `agentName` | 最近选择的 Agent。 |
| `captureMode` | 可信 Info 报告的实际 ebpf/libpcap。 |
| `fallbackReason` | auto 前置能力回退原因。 |
| `generation` | 已持久化的 capture generation，不是 metadata.generation。 |
| `received/written/dropped` | 跨 generation 的定期状态投影，公式见第 6 章。 |
| `transportLossUnknown` | 末端 transport 是否无法判定；一旦 true 永不在该 Session 恢复时清零。 |
| `conditions` | Ready condition；`Ready=True` 当且仅当 phase=Running。 |

当前没有 `lastStatsTime`。CRD 不给 phase/mode/count 设置 enum/minimum，也没有 spec 级 CEL immutability；UID/node 由 reconciler 检查，policyRef 有意允许接管。只有 `setSessionStatus` 和 `updateActiveStatus` 用 `retry.RetryOnConflict` 重新读取并写 status；`prepareSessionGeneration` 的 metadata Update 和后续 Status().Update 是直接调用，Policy controller 的 `initializeSession` 初始 Status().Update 也是直接调用，冲突/错误向调用者传播，没有这些函数内的 conflict retry。外层 controller-runtime 可因返回错误再次 reconcile，但不能据此宣称所有写都执行了 RetryOnConflict。`observedGeneration` 是 Kubernetes metadata.generation。

## 4.4 Policy 与 Session controllers

### Policy reconcile

1. 在同 namespace、相同 workloadRef、未删除的 Policy 中按 creationTimestamp 升序，再按 name 字典序选最老者。
2. 选中者写 `Conflict=False/WorkloadSelected`；其余写 `Conflict=True/WorkloadConflict`，observedGeneration 为 metadata.generation。
3. 非选中者不创建 Session；删除最老者后 watch fan-out 使次老者接管。
4. StatefulSet 直接是 Pod controller；Deployment 必须经 ReplicaSet 的 controlling owner 解析。无 controller、其他 kind 或读取失败的 Pod 被跳过。
5. 跳过删除中、空 UID、空 nodeName 的 Pod；此阶段不要求 phase Running。
6. 每 Pod UID 建一个 Session，正常名称为 lowercase `<policy>-<podUID>`，非法字符换 `-`；超长/空规范化名使用 SHA-256(policy+"/"+podUID) 前 16 hex 后缀，长名先截到 220，空基底用 `capture`。
7. labels 为 `kubecap.io/policy`、`kubecap.io/pod-uid`。接管保留 Session 对象名、UUID 和累计计数，只改 policyRef/label。所有 ownerReferences 被清空，清理由 reconciler 而非 GC 负责。

### Session reconcile/启动

- Session controller `MaxConcurrentReconciles=1`，另有全局锁串行 Reconcile/stopAll。
- 顺序检查：Session/Pod/Policy 是否存在、Pod 同名替换、UID/node 身份、active hash、Completed/终态配置、hostNetwork、Running 容器、同节点 Ready Agent。
- **外层 Reconcile** 中，无 Running 容器为 `Pending/NoRunningContainer`，无 Agent 为 `Pending/AgentUnavailable`，均返回 `RequeueAfter=2s`；Policy NotFound 也先停 active run、写 `Pending/PolicyDeleted` 并返回 2 秒 requeue。
- **已建立的 runCapture 循环**不使用这个 2 秒结果，而调用 `sleepReconnect` 的 jittered exponential backoff。循环发现 Policy 丢失时写 `Pending/PolicyDeleted` 后继续当前 run；无 Running 容器或无 Agent 时，首轮 reconnect=false 为 Pending，建立过代次后的 reconnect=true 为 Degraded，原因仍为 NoRunningContainer/AgentUnavailable。`ToCaptureRequest` 的后续 no-container 分支会重置 reconnect=false 并写 Pending，但仍使用 reconnect sleep，而非 2 秒 RequeueAfter。
- Agent 必须在配置 namespace、同节点、Running、有 PodIP、未删除、Ready=True；身份 labels 三选一：`app.kubernetes.io/name=kubecap-agent`，或 `component=agent && part-of=kubecap`，或 `app=kubecap-agent`。多候选按 namespace/name 选第一个。
- 从 `pod.Status.ContainerStatuses` 顺序选第一个 Running 且 ContainerID 非空项，不使用 initContainerStatuses。
- 配置 hash 是对完整 ApplyDefaults 后 spec 的 JSON 做 SHA-256 的 64 位小写 hex。annotations `kubecap.io/config-hash` 与 `kubecap.io/config-generation` 先 ordinary Update，再 Status().Update generation；两步成功前不调 Agent。
- 默认化显式值与省略值 hash 相同；`storeRaw` 虽不下发 Agent 也参与 hash。metadata 成功/status 失败时重试复用 annotation 中的 generation 意图，不额外递增。
- 收到首条可信 Info 后才写 `Running/CaptureRunning`，mode/fallback 来自 Info；旧 mode/fallback 可在 Pending/Degraded 保留。

主要 phase/reason：`SessionPending`、`PolicyDeleted`、`NoRunningContainer`、`AgentUnavailable`、`CaptureStarting`、`CaptureRunning`、`KubernetesReadFailed`、`GenerationUpdateFailed`、`AgentStreamFailed`、`AgentIncompatible`、`IngestionQueueFull`、`IngestionFailed`、`AgentStreamEnded`、`AgentTransportLossUnknown`、`PodDeleted`、`TargetDeleted`、`PodReplaced`、`PodIdentityChanged`、`HostNetworkUnsupported`、`InvalidConfiguration`。同 hash 的终态配置错误不重启；hash 改变可解除配置类 Failed，Completed 永不重启。

来源：`internal/controller/policy_controller.go`、`internal/controller/conversion.go`、`internal/controller/session_controller.go`。

## 4.5 Target locator

1. Controller 传完整容器 ID；locator 只接受 `runtime://64-lowercase-hex`，runtime 名只含小写字母/数字/连字符。
2. 扫描 `PROC_ROOT`（默认 `/proc`）的数字目录和 `<pid>/cgroup`，读取失败跳过该 PID；按 `/` 分段、去末尾 `.scope`，匹配裸 ID 或 `containerd-`、`cri-containerd-`、`crio-`、`docker-` 前缀。必须完整组件匹配，短 ID/大小写变化不匹配；返回第一个 PID，不报歧义。
3. netns 路径为 `<ProcRoot>/<pid>/ns/net`。
4. eBPF 执行 `nsenter -t <pid> -n ip -o link show`，解析 `eth0@if17`，跳过 lo 和无 peer 项，选第一个有效 peer，再以主机 ifindex 查接口名。
5. libpcap 不查宿主 veth，直接把 netns 路径交给 nsenter。外部命令 stderr 有 64 KiB 上限，错误附 trim 后诊断。

来源：`internal/agent/target`、`internal/agent/ebpf/engine_linux.go`、`internal/agent/libpcap/engine.go`。

## 4.6 模式选择与 Composite 回退

先做通用校验；请求或 HostInfo 任一 `HostNetwork=true` 都拒绝。`BPFFilter!="" || SnapLen==0 || SnapLen>2048 || Interface!="any"` 为 libpcap-only。

| 条件 | 结果 |
| --- | --- |
| 显式 ebpf + libpcap-only | `requested options require libpcap`。 |
| libpcap，或 auto + libpcap-only | 必须 Libpcap=true，否则 unavailable。 |
| 显式 ebpf 且选项兼容 | 必须 EBPF=true。 |
| auto 且选项兼容 | EBPF 可用则优先，否则 Libpcap 可用则回退。 |
| 两者不可用 | `no capture engine is available`。 |
| 空/未知 mode | `invalid capture mode`；RPC 不做策略默认化。 |

Composite 只有在 `auto`、eBPF **未发任何事件**、context 未结束、错误链含 `CapabilityError`、libpcap 可用时才回退，并把能力错误写 FallbackReason。显式 ebpf、普通错误、已经发 Info/Packet/Stats、取消、libpcap 不可用均不回退。运行期 ring/terminal 错误不启动第二引擎，避免重复流。

结构化过滤两侧组间 AND、组内 OR；raw 与 structured 在 libpcap 中以 `(raw) and (structured)` 合并。eBPF CIDR 会 `Masked()` 规范化，libpcap 将原始文本交给 tcpdump；两侧不是任意 cBPF 等价层。

## 4.7 eBPF C、maps、TC、ring、限速、时间与生命周期

### 构建与加载

- `capture.c` 使用生成的 `vmlinux.h`，section 为 `tc/ingress`、`tc/egress`，license GPL；`bpf2go v0.20.0` 生成 amd64/arm64 object 与 Go bindings并提交仓库。
- `cilium/ebpf` CO-RE 加载不选择按内核版本的对象或自定义 BTF 路径。进程启动的 EBPF 能力只等于 BTF 文件可 stat；真正 memlock/verifier/ring/TC/权限在懒加载 Manager 时确定。
- `NewManager` 顺序：移除 memlock rlimit、加载 collection、打开共享 ring reader、初始化时钟、清理陈旧 KubeCAP filters、启动唯一 readLoop。非 Linux 返回带 platform 的 CapabilityError。

### 内核 ABI 与记录

| 项 | 当前值/语义 |
| --- | --- |
| `sessions` | HASH map，key=宿主 ifindex `u32`，value=session config，最多 1024；一个 ifindex 同时属于一个 Session。 |
| `events` | 共享 RINGBUF，16 MiB。 |
| 过滤/截断 | `MAX_FILTER_ITEMS=16`，`MAX_SNAP_LEN=2048`。 |
| Go ABI | 写 map 前强制 `unsafe.Sizeof(bpfSessionConfig)==816`，SessionID 必须是 16 字节 UUID。 |
| 查表/动作 | `skb->ifindex` 查 config；未找到或不匹配均 `TC_ACT_OK`，不阻断业务流量。 |
| 捕获长度 | 受 skb len、请求 snapLen、2048 三者约束；0 长度不产出。 |
| ring 记录 | 固定头 45 字节：UUID[0:16]、generation[16:24]、mono ns[24:32]、ifindex[32:36]、original len[36:40]、captured len[40:44]、direction[44]，数据从 45 开始。 |
| 方向/原始长 | 1=ingress、2=egress；original len=`skb->len`，从偏移 0 用 `bpf_skb_load_bytes` 拷贝。 |
| reserve/load 错误 | reserve 失败增加 ringbuf_dropped；load 失败 discard reservation但不增加 ring drop。 |

无任何结构化过滤时接受所有帧，包括非 IP。存在过滤时只解析 Ethernet 后的 IPv4/IPv6；IPv4 检查 IHL，IPv6 只读固定头 nexthdr；不遍历 VLAN、IPv4 分片或 IPv6 扩展头。TCP/UDP 可读端口，ICMP/ICMPv6 无端口；配置端口过滤时非 TCP/UDP 不匹配。所有 C 解析失败都只表示不匹配。

### 双 token bucket

包和字节 bucket 初始均为满的一秒预算，ingress/egress 共用 config 并由 `bpf_spin_lock` 串行。使用 `bpf_ktime_get_ns`，支持亚秒小数 refill 和余数保留，elapsed>=1s 直接填满；除法/乘法做溢出保护。只有包 token>0 且字节 token>=`skb->len` 才同时扣减并 accepted；失败不扣任何 bucket，总 rate_dropped 加一，packet/byte 细分可同时对同一包加一。字节成本是线长而非截断长。

Go/libpcap limiter 具有相同初始满桶、小数余数、失败不扣和受检饱和语义，但只由包读取 goroutine 使用；时钟倒退不 refill、不回拨 last。

### ring 分发与序列

- 单 Manager 一个 readLoop 解复用所有 Session。短于 45 字节、captured>2048、长度越界或时钟转换失败均为 Manager 全局 sticky terminal error。
- 先按 UUID 找 subscriber，再核对 generation；未知 UUID/代不匹配静默忽略。非法方向映射 unknown。
- 每 subscriber sequence 从 1 原子递增，在内部队列前分配；包 channel 容量 256，非阻塞失败增加 queueDropped，因此序号有洞。
- `received` 在尝试内部队列前递增；`sent` 只在成功写引擎输出 channel 后递增，不是 Server 确认。eBPF linkType 固定 1，数据复制。

### TC attach、替换与清理

正常启动先注册 subscriber/ownership；同 Session 有前任时取消并等待完整清理，前任清理失败则不更新 map、不 attach、不发 Info。随后 `sessions.Update(ifindex,cfg,UpdateAny)`，添加/复用 clsact，列出双向 filters，在 1..65535 选两侧都空闲的最小 priority；以 ETH_P_ALL、handle `0:1`、名称 `kubecap`、DirectAction 先 ingress 后 egress。两侧成功才发 Info(mode=ebpf,linkType=1,hostInterface)。

不同 Session 抢同一 host ifindex 返回 CapabilityError。attachMu 只串行 KubeCAP；外部并发 priority 冲突不自动重试。egress 失败回滚 ingress。正常清理依次删 ingress/egress、按指针身份注销 subscriber/ownership、删自己的 map key；ENOENT/ENODEV/ENXIO 和 ErrKeyNotExist 视为已不存在。clsact qdisc 和外部 filters 不删除。

实际 detach 错误使 Manager 进入 sticky terminal 并通知全部 active subscriber；map delete 错误单独返回但不触发 failAll。terminal 后来源包括 ring read、畸形记录、时钟错误、detach/rollback；之后新 eBPF capture 在 setup 前以普通 runtime error 拒绝，不能误触发 auto capability fallback。启动清理只删类型为 BpfFilter 且名称精确为 `kubecap` 的 filters，不删相似名或旧 `capture_ingress/capture_egress` 名。

`Close` 幂等：取消全部 capture、关 reader、等 readLoop/subscriber cleanup、关闭 programs/maps，并 join sticky/reader/cleanup/object 错误。

### Stats 与时钟

eBPF 每 5 秒及退出前读 session map。Go 提供 Received/Sent/QueueDropped，内核提供 RateDropped、PacketRateDropped、ByteRateDropped、RingBufferDropped；内核 accepted 不直接成为 RPC 字段。周期写等待输出或取消；终止 Stats 用 `context.WithoutCancel` 加 10 秒，并必须在 map Delete 前完成。

生产时钟在每次包分发时成对读 CLOCK_MONOTONIC/CLOCK_REALTIME，公式为 `currentWall + (packetMono-currentMono)`，再转 UTC，因而跟踪 NTP slew/realtime step；读钟失败使 Manager terminal。

来源：`internal/agent/ebpf/bpf/capture.c`、`internal/agent/ebpf/config.go`、`internal/agent/ebpf/manager_linux.go`、`internal/agent/ebpf/clock.go`、`internal/agent/ebpf/generate.go`。

## 4.8 libpcap、nsenter 与 tcpdump

实际命令形态为：

```text
nsenter --net=<ProcRoot>/<pid>/ns/net tcpdump -U --immediate-mode -i <interface> [-y LINUX_SLL] -s <snapLen> -w - -- [combined BPF]
```

- `any` 强制 `LINUX_SLL`，避免当前 gopacket v1 uint8 LinkType 截断 SLL2=276。snapLen 原样传十进制，0 表示完整包。
- raw/structured 表达式固定组顺序为 protocols、source CIDRs、destination CIDRs、source ports、destination ports；过滤器前放 `--`，参数逐项 exec，不经过 shell。
- stdout 是 PCAP，stderr 至多 64 KiB。CommandContext 取消终止进程，取消时另关 stdout 解除读取阻塞；读错误且 context 活跃时 Kill 并 Wait，所有路径回收子进程。
- **当前行为**：libpcap 在 FindPID、cmd.Start 和 PCAP global header 之前就发 Info，linkType=0，hostInterface=请求 interface（any 时就是 any）。因此 Info 不证明 tcpdump ready；真实包 linkType 来自 PCAP header。
- `pcapgo.NewReader` 解 global header，没有独立 readiness 超时。每包 sequence 从 1 在限速前分配，UTC timestamp，方向 unknown，OriginalLength 取 CaptureInfo.Length，Data 复制。
- Received 包含所有已解码 PCAP 包，包括随后限速丢弃；Sent 只表示成功写引擎输出 channel。每 5 秒周期 Stats 为非阻塞发送，未 ready 就省略该累计快照；终止 Stats 用独立最多 10 秒 context，终止写错误被引擎忽略，RPC 层另做 drain 核算。
- tcpdump stderr 的 `N packets dropped by kernel`/`by the kernel` 第一处正数被加到 RingBufferDropped；字段名复用但来源不是 eBPF ring。
- context 取消优先返回 context 错误；为读错误而 SIGKILL 时保留原 read error；其他 wait error 优先于 read error。普通 EOF 在 PCAP reader 内转 nil，但长期引擎把 tcpdump 自主正常退出报告为 `unexpected tcpdump exit`。

来源：`internal/agent/libpcap/filter.go`、`internal/agent/libpcap/engine.go`、`internal/agent/libpcap/pcap.go`。

## 4.9 Agent protobuf、framing、Info/Stats、Stop 与 deadline

服务为 `GetInfo` unary、`StopCapture` unary、`Capture` server-stream。`GetInfoRequest` 与 `StopCaptureResponse` 为空；StopCaptureRequest 是 session_id(1)、generation(2)。GetInfoResponse 字段为 version(1)、node(2)、kernel(3)、architecture(4)、btf(5)、ebpf(6)、libpcap(7)，值来自链接版本、NODE_NAME、trim 后 `uname -r`、GOARCH 和能力探测。libpcap 能力要求 `tcpdump/nsenter/ip` 三者 LookPath 成功，provider 错误为 gRPC Unavailable。

### CaptureRequest 字段

| 编号 | 字段 | 规则 |
| ---: | --- | --- |
| 1 | `session_id` | 非空；eBPF 另要求 UUID。 |
| 2 | `generation` | 非零且由 coordinator 做严格代际仲裁。 |
| 3 | `pod_uid` | 透传，Agent 通用校验不强制。 |
| 4 | `container_id` | 非空，locator 要求 qualified 64-hex。 |
| 5/6 | `mode/interface` | auto/ebpf/libpcap；策略默认不适用于裸 RPC。 |
| 7 | `filter` | protocols、source/destination CIDRs、source/destination PortRanges。 |
| 8 | `bpf_filter` | raw BPF，只能 libpcap。 |
| 9/10/11 | `snap_len/max_packets_per_second/max_bytes_per_second` | snap 0 或 >=64；两个 rate 非零。 |
| 12 | `host_network` | true 一律拒绝。 |
| 13 | `configuration_version` | 原样透传，不改变引擎行为。 |
| 14 | `start_deadline` | 必填 Timestamp；Server 发 now+5min。 |

Filter 字段为 protocols(1)、source_cidrs(2)、destination_cidrs(3)、source_ports(4)、destination_ports(5)；PortRange 为 first(1)、last(2)，proto 类型均为 uint32。RPC 转换显式拒绝 nil、0、>65535、first>last，防止 uint16 截断。CaptureEvent oneof 为 `Info=1`、`PacketBatch=2`、`Stats=3`。Info 为 mode(1)、link_type(2)、host_interface(3)、fallback_reason(4)。PacketEvent 为 session_id(1)、generation(2)、sequence(3)、timestamp_ns(4)、link_type(5)、direction(6)、original_length(7)、captured_bytes(8)。Stats 七字段依次为 received(1)、sent(2)、rate_dropped(3)、ring_buffer_dropped(4)、queue_dropped(5)、packet_rate_dropped(6)、byte_rate_dropped(7)。

proto JSON 示例（uint64 按 proto JSON 规范编码为字符串，空值可省略）：

```json
{
  "sessionId": "3d6f2b70-2c64-4c82-9f2e-e6e236a9db51",
  "generation": "1",
  "podUid": "b58a43d3-0ed4-4e7e-a5a0-cd272a1c55e5",
  "containerId": "containerd://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "mode": "auto",
  "interface": "any",
  "filter": {"protocols": ["tcp"]},
  "snapLen": 2048,
  "maxPacketsPerSecond": "1000",
  "maxBytesPerSecond": "1048576",
  "configurationVersion": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "startDeadline": "2026-12-02T00:05:00Z"
}
```

```json
{"batch":{"packets":[{"sessionId":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","generation":"1","sequence":"1","timestampNs":"1796169600000000000","linkType":1,"direction":"ingress","originalLength":4,"capturedBytes":"AAEC"}]}}
```

### Info 与 batching

- 引擎 event channel 容量 256。首事件必须恰好只有 Info；Packet/Stats 先行、Info 与 Packet 同现、未发 Info 正常结束、重复 Info 都是 Internal。Info 成功发送后才接受 Packet/Stats。实现上 Info 后完全空的内部 capture.Event 会被忽略，但 Controller 会拒绝外部空 protobuf event。
- 每批最多 256 包，部分批默认 10ms flush；Stats 前和结束时 flush。
- 单个序列化 CaptureEvent 应用层默认上限 3 MiB。估算值是每包 singleton `proto.Size` 之和，较实际多包消息保守；新包超限先 flush，恰好等于允许并立即 flush。
- 单包自身超限不发送，增加 transportDropped/最终 QueueDropped，不因此必然终止 RPC。Info/Stats 不受 3 MiB batch 限制。
- 未自定义 gRPC MaxSend/RecvMsgSize，仍受默认 4 MiB receive limit 等 gRPC 约束。

### 终止 drain

`finish` 先 cancel engine；发送失败/stream 结束时将未发送 batch 记 discarded，继续 drain 到 channel 关闭并保留最后 Stats；等 engine 返回，在可发送时最后 flush；把 transportDropped 加入最新 QueueDropped；若终止 Stats 与上次不同则发送；最后计算错误。只要 discarded>0，错误追加 `transport delivery unknown (discarded=N)`。因此 QueueDropped 可合并 eBPF 内部队列与 RPC transport 丢弃，Sent 不回减。

### generation coordinator 与 tombstone

每 Session 记录 latest、active、pending、completedAt：

```text
新 ID/gen N -> pending(N) -> active(N) -> completed/tombstone(N)
active(N) + 新 N+1 -> pending(N+1) + cancel active(N)
                   -> 等整个旧 Capture handler release -> active(N+1)
```

generation<=latest 永远 stale；更大 generation 可替代 completed。新 pending 取消 active 并等 done，done 在整个 handler deferred release 后关闭。若 gen3 在 gen2 pending 时到来，latest=3，gen2 放弃，gen3 等原 active。pending 在激活前取消不能同值复活。StopCapture 要求非空 Session/非零 generation，可取消 pending 和 active 并依次等两者 done；成功表示 handler 已释放，不只是发出 cancel。最新 completed tombstone 没有 active/pending 可等并返回成功；不存在、未来或 stale generation 为 FailedPrecondition，不分配历史。

completed tombstone 默认 10 分钟、容量 4096 Session；active/pending 不回收，时钟倒退只延长。容量满拒绝新 ID 为 ResourceExhausted，不逐出未到期记录；已有 ID 可更新 generation。Controller 永不复用 UUID 是长期防重放的必要条件。

### start deadline 的实际边界

Agent 在请求字段/coordinator 状态变更前检查：nil/非法为 InvalidArgument，`deadline<=now` 为 DeadlineExceeded，`deadline>now+10min` 为 InvalidArgument；恰好 10 分钟可接受。5 分钟 TTL 与 10 分钟上界配合延迟 RPC/tombstone，但当前只在入口检查一次，pending 等待期不会再次到期，故它是**启动准入期限**而非激活硬截止。

### gRPC 终止状态

请求/时间戳错误为 InvalidArgument，过期 deadline 为 DeadlineExceeded，stale/equal 为 FailedPrecondition，历史满为 ResourceExhausted，stream 取消/超时为 Canceled/DeadlineExceeded，普通 engine error 或 engine 自主 cancellation 为 Internal。send error 保留原状态码。coordinator 取消且 engine 错误链只含 cancellation 时才返回 canonical `context canceled`/`context deadline exceeded`；joined cleanup 或 unknown delivery 文本不是干净完成。

来源：`api/agent/v1/agent.proto`、`internal/agent/rpc/service.go`、`internal/agent/rpc/coordinator.go`、`internal/agent/rpc/conversion.go`、`internal/agent/rpc/server.go`。

## 4.10 Controller Agent client、重连与 pre-Info 停止

- Controller mTLS 最低 TLS 1.2。代码虽设置 `InsecureSkipVerify=true`，回调中手动解析证书、构造 intermediate pool、执行 Roots+ServerAuth 链验证并要求 Agent URI，并非跳过安全验证。
- 每次 Capture 前 GetInfo/版本协商；请求包必须匹配 Session/generation，linkType<=uint16；duplicate Info、nil batch/packet/Stats、空事件均协议错误。packet bytes 深拷贝。
- Controller packets/stats/terminal channels 容量分别 256/16/1；只有实际写 packets channel 才增加 Agent packet metric。
- Stop handle 用 sync.Once，在 Capture RPC 发出前注册，故首 Info 阻塞也能停止。Stop 先用**独立 mTLS 连接** StopCapture，最多 10 秒等待远端 cleanup，再 cancel 本地 Capture 并 close 原连接；远端失败也执行本地清理。
- Capture 发出后的首 Info/协议失败先尝试同一 Stop，并无条件 latch transportLossUnknown；即使 Stop 成功也不能证明 pre-Info 排队包完整交付。Capture 未发出前的 GetInfo/兼容性失败不走此 unknown 规则。
- 重连 min=250ms、max=5s，第 attempt 次 base=`min(max,min*2^attempt)`，实际 delay 在 `[base-base/2,base]` 均匀随机。同一 run attempt 不因 Running 显式重置。旧 stream/ingestion 完全结束后才以新 generation 重连，不重放旧流。
- 只有递归 cancellation-only 或精确 canonical gRPC Canceled/DeadlineExceeded 是受控完成；任何 `transport delivery unknown`、真实 RPC 错误、joined cleanup、Stop 未确认都 latch unknown。普通非受控 `io.EOF` 只进入 `AgentStreamEnded` 并无回填重连，本身不置 unknown。

来源：`internal/controller/agent_client.go`、`internal/controller/session_controller.go`。

## 4.11 Ingestion、batch、背压、shutdown 与核算

每个 capture incarnation 有一个 input pump、容量 QueueSize 的 queue、一个 batch consumer 和 Session-local protocol processor。生产默认 queue=10000、batch=5000 packets、interval=500ms；非正 Config 回默认。生产 `INGEST_QUEUE_SIZE` 和 `CLICKHOUSE_BATCH_SIZE` env 要求正整数；`CLICKHOUSE_BATCH_INTERVAL` 在入口只要求可 ParseDuration，零/负 duration 会传给 Ingester 并回退为 500ms，并非入口拒绝。

1. input 每包先 Received++，再非阻塞入队；满则丢新包、QueueDropped++，随后 OnQueueDrop，Controller 标 `Degraded/IngestionQueueFull`。
2. consumer 做基础 Decode 与应用解析，清 transient ApplicationPayload，再 append packets/raw/messages。storeRaw=false 只抑制 raw，metadata/messages 照常。
3. 达 BatchSize 立即 WriteBatch，否则 timer flush 部分批；input 正常关闭后关闭 queue，drain 已接受项和最后部分批。`len(packets)==0` 不调用 writer。
4. WriteBatch 整体成功才 Persisted+=N、Hub.PublishBatch、Published+=N；失败不 publish。
5. writer error/取消时，令 pending=当前未成功批长度、queued=queue 长度：parent 未取消则 WriteDropped+=pending+queued；parent 已取消则 Abandoned+=pending+queued。pump 随后 drain 未入队 input，每个也 Received++ 并归 WriteDropped 或 Abandoned。
6. writer error 后 cancel producer/internal context、等 pump 退出并上抛，Controller 以 IngestionFailed 重连新代。

coordinated final flush 同时配置 CancelCapture 和 FinalFlushTimeout>0 时，parent 取消先停止 Agent producer/关闭 input，再用 `context.WithoutCancel(parent)` 加 10 秒生产预算继续 drain 和写库。成功 drain 可返回 nil；超时/失败按 abandoned 核算。最后等待 pumpDone 没有独立额外 deadline，生产依赖 Agent channel 正常关闭。

Ingester Persisted/Written 表示整个 WriteBatch 调用成功，不是三表事务证明；部分表可能已落库，失败批仍保守计 loss。重试复用业务 key，读取 canonicalization 去重。

来源：`internal/ingest/ingester.go`、`cmd/kubecap-server/main.go`。

## 4.12 Packet decoder、详情、连接身份与应用协议

### 基础包与 detailsJSON

- 支持 Ethernet=1、Linux SLL=113；其他 link type 写 `parseError=unsupported link type N`，仍保留身份、时间、长度和 frame details。
- CapturedLength 永远为实际 `len(Data)`，OriginalLength 来自 Agent。IPv4/IPv6 用 `net.IP.String()` 规范化；TCP/UDP header 不完整时不伪造 port/flags/payload。
- TCP flags 是 9-bit：FIN 0x001、SYN 0x002、RST 0x004、PSH 0x008、ACK 0x010、URG 0x020、ECE 0x040、CWR 0x080、NS 0x100。ICMP/ICMPv6 无 ports/tcpFlags。
- Summary 从 `Packet` 逐步变为 transport 名及 `<Protocol> <source> -> <destination>`；IPv6 endpoint 用方括号。gopacket ErrorLayer 优先成为 parseError，否则截断 metadata 写 `packet truncated`。
- detailsJSON 只含基础非敏感元数据：`frame{value,offset,length,capturedLength,originalLength,linkType}`、`layers[]{value,offset,length}`、`network{protocol,source,destination}`、`transport{protocol,sourcePort,destinationPort}`，TCP 另有 sequence/flags。offset 是 captured frame 绝对偏移。
- Summary/DetailsJSON 不含 HTTP target、headers、body 或 application payload。ApplicationPayload/TCPSequence/SYN/FIN/RST 只作重组瞬态字段；rawPacket 是原始字节权威来源。

### connection/flow 身份

只有带 src/dst IP、ports 且 transport TCP/UDP 的包参与应用连接。canonical key 是 transport 加按 IP、再 port 排序的两个 endpoint；FlowID 为对 transport、0、排序后 IP/0/port 字节的 FNV-64a。

SYN 且尚无连接/重组状态时建立 client/server orientation，SYN+ACK 反转以匹配握手；midstream 无 SYN 默认 canonical low endpoint 为 client。已有 incarnation 时 late SYN 不反转。connection tracker 每 Session 65536，只保留 SYN orientation，RST 或双方 FIN 删除；reassembler 另有 65536 connection 上限。纯 ACK 无 data/FIN/SYN 不分配 flow。ProtocolMessage.Direction 是触发完成包的 ingress/egress/unknown，不是内部 client/server。

### TCP 重组和资源

- 每 Session 独立 Reassembler/flow map，整个 Server Ingester 共享并发安全 ReservationBudget。默认 per-flow 1 MiB、Server global 512 MiB、connections=65536、idle=2 分钟。
- reserve 同时检查 per-flow、reassembler/global 数值和共享 ledger；失败释放该 flow 应用状态并 disable，只影响应用解析，基础包仍写。
- 这是逻辑预算而非 Go heap/RSS 测量。除 payload 外还计 pending metadata、packet provenance、detection ranges、HTTP outstanding request 和 DNS query 等。pending entry 公式为 `len(data)+64+16*len(packetSequences)+24*max(0,len(spans)-1)`；唯一 packet provenance 每包 16 bytes，detection range 24 bytes；HTTP request 为 `256+len(method)+len(target)+len(redactedTarget)`，DNS query 为 `256+len(question)`。
- 每 flow 最多 128 个未终结 HTTP request、256 个未回应 DNS query；达到上限 disable，不驱逐旧上下文后猜测关联。
- TCP 序号按 uint32 wrap 相对值处理，裁剪已消费/重叠字节，合并相邻 range，只对唯一新字节收费；关联 packet sequence 去重升序。
- RST 无条件移除；双向 FIN 移除并释放。不完整 HTTP 在 FIN 不伪造完成；close-delimited response 可在 FIN 完成并关联 FIN 包。
- 活动 flow 更新同一 expiry heap entry；disabled 后续数据不刷新 idle deadline。HTTP Upgrade 101 与 CONNECT 2xx 后转 opaque。
- **当前行为**：expiry 是 lazy，只在 Accept/AcceptSegment/HasConnection/DNS 入口触发，无后台 sweeper；完全无调用时靠最终 Close 释放。

### HTTP/1.x

支持合法 token method 的 HTTP/1.0/1.1 request line 和 response prefix，双向检测；Content-Length、chunked/extensions/trailers、close-delimited、no-body、连续与 pipelined 消息。合法前缀消息不因同 segment 后续 malformed 而撤回，但后续解析 disable。

每 flow messageID 单调递增。请求在 header 解析时注册 ID，允许 early 1xx 关联尚未收完 body 的请求；response 的 request_message_id 指向配对请求，未配对响应不伪造 request ID。最终响应结束 outstanding request。

full request details 含 kind/method/target/http_version/host/headers/body/body_bytes，可含 trailers；response 含 kind/http_version/status/status_text/headers/body/body_bytes，可含 trailers 和 request method/target。full/redacted JSON 注入 flow_id、message_id、可选 request_message_id。Ingester 持久化 full DetailsJSON，API 对无 viewpayload 用户动态脱敏。

### DNS

UDP 直接解析 payload；TCP 用 2-byte big-endian length prefix，长度至少 12 且必须匹配 frame。details 含 id、response、opcode、authoritative、truncated、RD/RA、response_code、questions、answers、authorities、additionals；RR 含 name/type/class/ttl/data_base64 和按类型解码的 data。

每个 query/response 分配 messageID；response 在同 flow 按 16-bit transaction ID 和方向 FIFO 配对，ID=0 有效。未配对响应仍保存，无 requestMessageSequence。DNSQuery/DNSType 只取第一个 question。malformed UDP DNS 在分配 flow 前返回；malformed TCP DNS 可 disable flow但保留已完成前缀。

### 消息 key、时间与 latency

- 消息业务唯一键为 `(sessionID,generation,flowID,messageSequence)`。`ProtocolMessage.Key` 是使消息完成的当前 packet key，不是 messageID。
- packetSequences 是重组涉及的全部包序号去重升序数组，可含 FIN，同包多个消息可共享序号。
- Timestamp 优先 ApplicationMessage.Timestamp，zero 时回退当前 packet。HTTP 使用消息首段时间；UDP DNS 用 datagram 时间；TCP DNS 用当前处理片段时间。
- HTTP/DNS latency = response event timestamp - paired request/query timestamp，只有严格为正才设置，否则 0；存 uint64 ns，API 为 `latencyNanos`。它不是 ClickHouse 写延迟或 WebSocket live latency。

来源：`internal/protocol/decode.go`、`internal/protocol/details.go`、`internal/protocol/reassembly.go`、`internal/protocol/budget.go`、`internal/protocol/http1.go`、`internal/protocol/dns.go`、`internal/ingest/ingester.go`。

## 4.13 Live Hub、WebSocket 与 gap

- 生产 Hub maxClients=10000，每 WebSocket queue 默认 256 events。maxClients<0 归一为 0；达到上限时 Subscribe 返回已关闭 channel/no-op cancel，已升级连接随后关闭。size<=0 的订阅容量归一为 1。
- 按 SessionID 路由，unsubscribe 幂等并 close channel；发布不等待慢客户端。QueueDepth 是同 Session 所有 subscriber 的 queued **events** 之和，不是 packet 数。
- Ingester 只在 WriteBatch 成功后 PublishBatch。PublishBatch 按 Session 分组、保序、切成最多 64 packets 的 chunk；单包为 `packet`，多包为 `batch`。WebSocket 可非阻塞合并已排队单包到 64，遇预批或 Gap 先写前序，不隐藏 gap。
- 写 deadline 10s、ping 50s、pong/read deadline 60s、read limit 1024、read/write buffers 各 4096。客户端消息只用于检测断开，无命令协议。

队列满时，Hub drain 该 subscriber 当前 events，加当前未入队 chunk，压缩成一个 Gap；旧 Gap 也合并。每 generation 的 `fromSequence=min`、`throughSequence=max`，是 drained+current packet 的 inclusive envelope，**不表示区间内每个整数都曾捕获**。ranges 按 generation 升序；单代同时填顶层 generation/from/through，多代这三个字段为零。lastSequence 始终是最大 throughSequence，只是兼容 alias，不能还原多代范围。

Gap 后队列继续接收新包。Hub 不重连回填，也不会为 Agent reconnect 自动合成 gap；后者由 Session Degraded/generation/unknown 和浏览器 full-Session reconciliation 表示。

Wire JSON 示例：

```json
{"type":"gap","sessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","generation":2,"fromSequence":41,"throughSequence":42,"lastSequence":42,"ranges":[{"Generation":2,"FromSequence":41,"ThroughSequence":42}]}
```

顶层 `generation/fromSequence/throughSequence` 由 WebSocket handler 显式写成小写；嵌套 `ranges` 直接序列化没有 JSON tags 的 `traffic.GapRange`，所以当前实际成员是大写 `Generation/FromSequence/ThroughSequence`，不是目标合同中的小写形式。浏览器却读取小写 range 字段，并对任何非空 `ranges` 直接返回、不回退到有效的顶层字段。因此真实 Hub 生成的单代和多代 Gap 都可能含 undefined range 值、匹配不到应有行，却仍显示恢复完成。现有小写前端 fixture、仅检查顶层字段的 Server 测试及无 `ranges` 的 Playwright legacy gap 均未覆盖真实 Server JSON 到浏览器的恢复链路；最终 acceptance 的 gap 数为 0，也不是该链路通过的证据。这是当前**正确性缺口**，登记于第 11.2 节及第 20 卷 COR-06；后续需统一 wire DTO/显式小写 tags，并补真实单代、多代回归。

```json
{"type":"packet","packet":{"id":"M2Q2ZjJiNzAtMmM2NC00YzgyLTlmMmUtZTZlMjM2YTlkYjUxOjI6NDM","sessionID":"3d6f2b70-2c64-4c82-9f2e-e6e236a9db51","generation":2,"sequence":43,"namespace":"shop","timestamp":"2026-12-02T00:00:01Z","source":"10.0.0.1:12345","destination":"10.0.0.2:80","protocol":"TCP","length":100,"capturedLength":100,"originalLength":100,"summary":"TCP 10.0.0.1:12345 -> 10.0.0.2:80","details":{}}}
```

来源：`internal/ingest/hub.go`、`internal/serverapi/websocket.go`、`internal/traffic/types.go`。

## 4.14 ClickHouse：完整 schema、迁移、重试、查询与 raw

### 表共同属性

三表均位于当前连接的 database，使用无显式 version 列的 `ReplacingMergeTree`，`PARTITION BY eventDate`；时间戳为 `DateTime64(9,'UTC')`，`eventDate Date MATERIALIZED toDate(<timestamp>)`。TTL 为行时间戳加整小时 DELETE，默认 metadata/messages 168h、raw 24h。

### `packets`

`ORDER BY (sessionID,generation,sequence)`，默认 `TTL eventTime + 168h`。完整列：

| 列 | ClickHouse 类型 |
| --- | --- |
| eventTime | DateTime64(9,'UTC') |
| eventDate | Date MATERIALIZED toDate(eventTime) |
| sessionID | UUID |
| generation, sequence | UInt64, UInt64 |
| namespace, workloadKind, workloadName | LowCardinality(String) |
| podName, podUID | String, String |
| nodeName | LowCardinality(String) |
| linkType | UInt16 |
| direction | LowCardinality(String) |
| originalLength, capturedLength | UInt32, UInt32 |
| ipVersion | UInt8 |
| srcIP, dstIP | String, String |
| srcPort, dstPort | Nullable(UInt16), Nullable(UInt16) |
| transportProtocol | LowCardinality(String) |
| tcpFlags | Nullable(UInt16) |
| layers | Array(String) |
| summary, detailsJSON, parseError | String, String, String |

### `packet_payloads`

`ORDER BY (sessionID,generation,sequence)`，默认 `TTL eventTime + 24h`。完整列为：

| 列 | 类型 |
| --- | --- |
| eventTime | DateTime64(9,'UTC') |
| eventDate | Date MATERIALIZED toDate(eventTime) |
| sessionID | UUID |
| generation, sequence | UInt64, UInt64 |
| linkType | UInt16 |
| rawPacket | String，承载任意原始字节 |

storeRaw=false 不写此表。raw 可因 TTL 先消失，而 metadata/messages 仍存在。

### `protocol_messages`

`ORDER BY (sessionID,generation,flowID,messageSequence)`，默认 `TTL messageTimestamp + 168h`；`sequence` 不是唯一键。完整列为：

| 列 | 类型 |
| --- | --- |
| messageTimestamp | DateTime64(9,'UTC') |
| eventDate | Date MATERIALIZED toDate(messageTimestamp) |
| sessionID | UUID |
| generation, sequence, flowID, messageSequence | UInt64 |
| protocol, direction | LowCardinality(String) |
| requestMessageSequence | Nullable(UInt64) |
| method | LowCardinality(String) |
| target | String |
| httpStatus | Nullable(UInt16) |
| dnsQuery | String |
| dnsType, dnsResponseCode | LowCardinality(String) |
| latencyNs | UInt64 |
| detailsJSON | String |
| packetSequences | Array(UInt64) |

### Migration 与 TTL

启动先验证两个 TTL>0 且为整数小时；把 embedded schema 中 168/24 替换为配置值，依次执行三个 `CREATE TABLE IF NOT EXISTS`，再依次对 packets、packet_payloads、protocol_messages 执行 `ALTER TABLE ... MODIFY TTL ... DELETE`，正常共 6 statements。任一失败停止，生产 context 30 秒。

当前没有 schema version 表、通用列/ORDER BY/engine/partition migration；`IF NOT EXISTS` 不会把旧表列结构升级为当前 schema。

### 写入与重试

`WriteBatch` 固定 packets -> packet_payloads -> protocol_messages，空部分跳过，无跨表事务。每表 PrepareBatch、按列 append、Send、defer Abort；所有时间先 UTC，重试复用记录和业务 key。

每个表每次逻辑调用最多 5 次真实 attempt（首次+4 retry），backoff 25/50/100/200ms。可重试 io.EOF、UnexpectedEOF、ErrClosedPipe、ECONNRESET、EPIPE、ECONNREFUSED、任意 net.Error，以及 ClickHouse exception 159/202/203/209/210/252/319/999。context canceled/deadline、永久 SQL/其他错误不重试，等待可被 context 取消。

`accepted_records_total` 统计每表成功接受的输入行数，重复重试成功也计入，不等于 canonical unique rows。不能依赖后台 merge 及时去重。

### 确定性 canonicalization 与排序

- packets：先应用所有 PacketFilter，再按 `(sessionID,generation,sequence)` 分区做 row_number；以 eventTime DESC，随后 namespace、workloadKind、workloadName、podName、podUID、nodeName、linkType、direction、originalLength、capturedLength、ipVersion、srcIP、dstIP、srcPort、dstPort、transportProtocol、tcpFlags、layers、summary、detailsJSON、parseError 全部 DESC，rank=1。过滤先于选版本，跨 partition 也去重。
- raw：内层按可选 session/generation 过滤，按包键分区，以 `eventTime DESC,linkType DESC,rawPacket DESC` 选 rank=1；namespace/时间等由 join 的 canonical selected_packets 强制。raw canonical 版本可来自时间窗外同 key。
- messages：selected_packets 先按 namespace/session/generation/packet eventTime 选 canonical；消息触发 packet key 必须在 selected_packets。flow/protocol/messageTimestamp 等过滤也在 rank 前。按 `(sessionID,generation,flowID,messageSequence)` 分区，以 messageTimestamp、sequence、protocol、direction、requestMessageSequence、method、target、httpStatus、dnsQuery、dnsType、dnsResponseCode、latencyNs、detailsJSON、packetSequences 全 DESC 选 rank=1。

PacketFilter 完整字段：namespace、sessionID、generation、sequence、workloadKind、workloadName、podName、protocol、summary、IP、srcIP、dstIP、port、srcPort、dstPort、from、to、cursor、limit。summary 为不区分大小写包含，IP/port 是源或目的 OR；时间为 `[from,to)`；用户值全部 named parameters。最终按 `(eventTime,sessionID,generation,sequence)` ASC，cursor 是同四元组严格 `>`，在 canonical 后 LIMIT 前。Store limit 0->100、负数->1、>1000->1000；HTTP 默认 200、显式正值、cap1000。返回数等于 limit 时给 nextCursor，不额外探测是否真有下一页。

MessageFilter 为 namespace（Store 强制）、sessionID、generation、flowID、protocol、from、to、limit；同时约束 packet eventTime 和 messageTimestamp `[from,to)`。最终 `(messageTimestamp,sessionID,generation,flowID,messageSequence)` ASC，无 cursor，HTTP 默认 15 分钟/200/cap1000。

### raw 与 export Store 合同

raw range 公共输入要求 namespace、sessionID、from/to 必填且 from<to，禁止 cursor/非零 limit，generation 可选。

- `ReadRawPacket(key)` 以 session/generation canonical rows 限定 sequence，与 metadata INNER JOIN，孤儿 raw 不可读；无行返回 ErrRawPacketNotFound。Store 方法自身无 namespace，HTTP 先在同授权 namespace 查 packet。
- `StreamRaw` 只 emit 有 raw 的 selected packet，缺 raw metadata 不产生记录；顺序 `(raw.generation,raw.sequence,raw.eventTime,raw.sessionID)` ASC。
- `ExportCoverage` 是保留的独立查询：Total、Missing、Truncated、MinTime/MaxTime，以及 raw linkTypes。生产 Router interface 不包含它，HTTP 不执行独立 preflight。
- 生产 `StreamExport` 用**一个 SQL query/数据库快照**同时定义 selected_packets 与 canonical_payloads，LEFT JOIN + `join_use_nulls=1`。每个 metadata packet 都 emit，Raw=nil 表缺失；顺序 `(packet.generation,packet.sequence,packet.eventTime,packet.sessionID)` ASC。raw key 强制采用 packet key，OriginalLength 取 packet；timestamp 用 raw timestamp。callback/scan/iterate 错误会停止并返回。

来源：`internal/storage/clickhouse/schema.sql`、`internal/storage/clickhouse/store.go`、`internal/storage/clickhouse/query.go`。

## 4.15 Auth、session、SAR、redaction、Origin、CSRF 与限流

### 登录与 cookie

`POST /api/v1/auth/token` 先要求非空且允许的 Origin，再以 `DisallowUnknownFields` 解码至多 16 KiB 的一个 JSON 值并拒绝尾随第二个值；正常请求对象形如 `{"token":"..."}`。顶层 `null` 会被 Go 解码为空白 token，通过 JSON 阶段并消耗登录额度，随后按空白 token 认证失败返回 401，而不是 `invalid login JSON`。其他合法 JSON 在解码后同样计登录限流。空白 token 不调 TokenReview；非空 token 创建 authentication.k8s.io/v1 TokenReview，不设 audiences。API 错误、未认证或空 username 均失败。

成功使用 review 的 username/groups，生成独立随机 32 字节 RawURL-base64（43 字符）opaque session ID，不保存原 token。Session 固定约 8 小时，只存 Server 内存，重启失效；默认全量 4096、每 username 128，过期在下一次 Put/Get 清扫。200 响应：

```json
{"identity":"system:serviceaccount:shop:analyst","groups":["system:serviceaccounts","system:serviceaccounts:shop","system:authenticated"],"expires":"2026-12-02T08:00:00Z","csrfToken":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
```

Cookie `kubecap_session` 为 HttpOnly，`kubecap_csrf` 非 HttpOnly；均 Path=/、SameSite=Strict、Expires=session expiry，无 Max-Age。直接 TLS 或 `SECURE_COOKIES=true` 时 Secure。一般认证失败统一 401 `token authentication failed`；session/CSRF 容量满 429、Retry-After 60，并回滚新 session，不逐出已有项。

logout 要求有效 session、Origin+CSRF，只删除当前 session/CSRF；204，并用 MaxAge=-1、Unix(1,0) 清两个 cookie。普通 API 不接受 Authorization bearer 代替 session。

### Origin 与 CSRF

Origin 必须可解析、有 scheme/host，无 path/query/fragment/userinfo；scheme/host 小写比较并包含实际端口。先匹配 `ALLOWED_ORIGINS`，再允许请求同源；同源 scheme 只看 `req.TLS`，host 用 req.Host，**不读 Forwarded/X-Forwarded-Proto**。TLS 在代理终止时必须配置精确 https origin。登录、所有 policy 写、logout、WebSocket 都要显式 Origin；普通读取不要求 Origin/CSRF。没有通用 CORS 成功头或 OPTIONS 路由。

CSRF 同时要求 `kubecap_csrf` cookie 与 `X-CSRF-Token` 常量时间相等，并等于当前 opaque session 对应的服务端随机记录。CSRF map 上限 4096，过期在登录/校验时清扫；缺失为 403 required，不符为 403 invalid。

### 固定窗口限流

默认每 peer 10 次/分钟、全局 100 次/分钟，从首次计入请求开始一分钟窗口。通过 Origin 和 JSON 解析的登录均计数，包括 TokenReview 失败/空白 token；malformed JSON 不计。peer 是 RemoteAddr 去端口，不信 X-Forwarded-For，代理后可能共享；peer map 最多 1024 新地址，过期在下一次登录清扫。超限在 TokenReview 前 429、Retry-After 60；env 覆盖必须正整数，0/负数不能禁用。

### SAR 矩阵

所有自定义 pod 权限为 namespaced core group `""`、resource `pods`，无 resourceName/subresource。只有 `Allowed && !Denied` 才通过；nil/API error fail closed。

| API | SAR（代码顺序） |
| --- | --- |
| workloads | core pods/viewtraffic；apps deployments/get、deployments/list、statefulsets/get、statefulsets/list，五个全过才 List。 |
| policies list、sessions list | core pods/viewtraffic。 |
| policies create/update/delete | core pods/capture，不是对 capturepolicies CRD 做 SAR。 |
| packets list/detail、protocol-messages | 必须 viewtraffic；再查 viewpayload 决定 full 或 redacted。 |
| export.pcap | 只查 viewpayload，不额外查 viewtraffic，无 metadata 降级导出。 |
| live | 只查 viewtraffic，不查 viewpayload；事件始终脱敏。 |
| login/logout/health/ready/metrics/static | 无 SAR，各有独立安全门。 |

SAR 使用登录时保存的 user、完整有序 groups、namespace/group/resource/verb。允许和拒绝均缓存 30 秒，key 含 user、无碰撞长度编码 groups 及全部资源属性；全局 4096、每 user 512，满时不缓存新 key，过期调用时清扫，API 错误不缓存。RBAC 变化最长受旧缓存约 30 秒影响，group 顺序不同是不同 key。

### 脱敏

无 viewpayload 的历史 packet/message 与所有 live packet 清 ApplicationPayload、不输出 rawBase64，并递归处理 details：

- 删除大小写不敏感 key `body,payload,raw,raw_packet,rawpacket,summary`。
- target 去 query、空 query 标记、fragment、userinfo，保留 path/scheme/host；malformed fail closed 为 `/`，非字符串 target 删除。
- headers/trailers 删除 Authorization、Proxy-Authorization、Cookie、Set-Cookie、X-API-Key、API-Key、X-Auth-Token、X-Access-Token、X-CSRF-Token，大小写不敏感。
- malformed/trailing JSON 或非 object 根变 `{}`；数字用 json.Number，packetSequences 深拷贝。message 顶层 Target 同样处理，method/status/DNS/latency metadata 保留；packet 顶层 Summary 按基础安全 summary 输出。
- 有 viewpayload 的历史 details/target 不脱敏，detail MAY 含 standard-base64 raw；WebSocket 即使用户有 viewpayload 也始终脱敏。

来源：`internal/auth`、`internal/serverapi/auth_handlers.go`、`internal/serverapi/router.go`、`internal/serverapi/packet_handlers.go`、`internal/serverapi/websocket.go`。

## 4.16 完整 HTTP 路由、过滤与 DTO

所有应用 Router 响应及静态 GET 设置 `X-Content-Type-Options: nosniff`、`Cache-Control: no-store`。常规错误体为 `{"error":{"message":"..."}}`；ServeMux 的未知路由/方法仍可为标准 404/405。非 API GET 从嵌入 `web/dist` 提供文件，不存在时回退 SPA `/`；`/api`、`/healthz`、`/readyz` 永不 fallback，非 GET 静态路径不 fallback。

下表“认证”均指有效 `kubecap_session`；缺失 401 authentication required，无效/过期 401 session expired or invalid。session-authenticated 路由的 Authenticator/Sessions 未配置为 503；登录本身只显式处理 nil Authenticator，不支持把 Authenticator 非 nil、Sessions 为 nil 的部分构造当成有同样安全保证，生产会同时构造二者。namespace 空为 400；Authorizer 未配置 503，SAR API 错误 503，明确拒绝 403。后端未配置为相应 503。

| 方法与路径 | 请求/成功响应 | 安全门与行为 |
| --- | --- | --- |
| POST `/api/v1/auth/token` | token JSON -> 200 identity/groups/expires/csrfToken | Origin -> body -> rate -> TokenReview。 |
| POST `/api/v1/logout` | 空 -> 204 | session -> Origin+CSRF，无 SAR。 |
| GET `/api/v1/workloads?namespace=NS` | `{"workloads":[{kind,namespace,name}]}` | 五项 SAR 全过；仅 Deployment/StatefulSet。 |
| GET `/api/v1/policies?namespace=NS` | `{"policies":[CapturePolicy]}` | viewtraffic。 |
| POST `/api/v1/policies?namespace=NS` | body `{metadata,spec}` -> 201 CapturePolicy | Origin+CSRF -> 严格 JSON -> namespace -> capture -> defaults/validation -> Create。 |
| PUT `/api/v1/policies/{name}?namespace=NS` | -> 200 CapturePolicy | Origin+CSRF、capture、Get、仅替换 spec、不可变 workloadRef。 |
| DELETE `/api/v1/policies/{name}?namespace=NS` | -> 204 | Origin+CSRF、capture、Delete。 |
| GET `/api/v1/sessions?namespace=NS` | `{"sessions":[CaptureSession]}` | viewtraffic。 |
| GET `/api/v1/packets?...` | `{"packets":[packetDTO],"nextCursor"?}` | viewtraffic，另查 viewpayload。 |
| GET `/api/v1/packets/{id}?namespace=NS` | packetDTO | 同 packets；仅 viewpayload 尝试 rawBase64。 |
| GET `/api/v1/protocol-messages?...` | `{"messages":[messageDTO]}` | 同 packets，无 cursor。 |
| GET `/api/v1/export.pcap?...` | classic PCAP | session -> Origin/CSRF 特殊门 -> viewpayload -> Store。 |
| GET `/api/v1/live?namespace=NS&session=ID` | 升级 WebSocket | session -> 参数 -> Origin -> viewtraffic -> namespace 内 session membership。 |
| GET `/healthz` | 200 `{"status":"ok"}` | 无认证。 |
| GET `/readyz` | 200 ready 或 503 unavailable JSON | 无认证；共享 3s context 依次检查 K8s 与 ClickHouse。 |
| GET `/metrics` | Prometheus text | 只在独立 admin listener，无认证/TLS。 |
| GET 其他非 API 路径 | 嵌入静态资源或 SPA index | 无 SAR；数据仍由 API 防护。 |

Policy 的 Kubernetes 错误映射：NotFound 404，AlreadyExists/Conflict 409，Invalid/BadRequest 400，其余 503；只有成功 create/update/delete 写 audit。

### Packet 查询

支持 `namespace` 必需，及 `session,generation,workloadKind,workloadName,pod`（空时接受 `podName` 别名）、`protocol,q,ip,srcIP,dstIP,port,srcPort,dstPort,from,to,limit,cursor`。from/to 接受 Unix 秒或 RFC3339Nano，默认 to=now、from=to-15min，要求 from<to。cursor 是 RawURL-base64 JSON `{EventTime,SessionID,Generation,Sequence}`；非法 400。

packetDTO 字段：`id,sessionID,generation,sequence,namespace,workloadKind?,workloadName?,podName?,timestamp,source,destination,protocol,length,capturedLength,originalLength,direction?,layers?,summary,parseError?,details,rawBase64?`。`length=originalLength`，为 0 时用 capturedLength；endpoint 用 net.JoinHostPort。id 通常 RawURL-base64(`session:generation:sequence`)，解析器兼容同格式明文。Detail 用 namespace+session+generation+sequence+Limit=1 精确查，找不到 404。

raw 不存在/TTL 过期时 detail 仍 200 metadata、无 rawBase64；其他 raw store 错误为通用 500 `raw packet unavailable`。其他 Store 查询错误为通用 503，不泄露 SQL。

### Protocol messages 查询

支持 `namespace,session,generation,flowID,protocol,from,to,limit`，时间/limit 同 packets，无 cursor；message 必须属于授权 namespace 的 canonical packet。

messageDTO 字段：`sessionID,generation,sequence,flowID,messageSequence,timestamp,protocol,direction,requestMessageSequence?,method?,target?,httpStatus?,dnsQuery?,dnsType?,dnsResponseCode?,latencyNanos?,details,packetSequences?`。

### Readiness

`/readyz` 默认 K8s 检查为 List CaptureSession Limit=1，ClickHouse 为 Ping；任一失败 503 `{"status":"unavailable","kubernetes":bool,"clickhouse":bool}`，全成功才 200 `{"status":"ready","kubernetes":true,"clickhouse":true}`。缺依赖 fail closed。

来源：`internal/serverapi/router.go`、`internal/serverapi/static.go`、`internal/serverapi/auth_handlers.go`、`internal/serverapi/policy_handlers.go`、`internal/serverapi/packet_handlers.go`、`internal/serverapi/websocket.go`。

## 4.17 PCAP snapshot、spool、资源、错误与 header

请求仅 GET `/api/v1/export.pcap`，必需 namespace、session、显式 from/to，generation 可选，from<to；不带其他 packet filters/limit/cursor。要求 session、CSRF、viewpayload。有 Origin 时走普通 allowed-origin+CSRF；无 Origin 时必须 `Sec-Fetch-Site: same-origin`，且 Referer 可解析、有 scheme/host、无 userinfo，其 origin 被允许，再查 CSRF。

生产流程先以一个 `StreamExport` 快照完整迭代、校验并编码到临时文件，成功前不提交 200/PCAP header；结束后 rewind、设置 Content-Length 再复制。响应复制失败 `panic(http.ErrAbortHandler)` 中止连接，不写成功 audit。

### 文件与 coverage

- classic PCAP，不是 pcapng；global header 24 bytes，file snaplen 固定 1 MiB，单 link type。
- 第一条 metadata（即使 raw 缺失）确定 link type；之后所有 metadata linkType 及 raw linkType 必须一致，混合为 409。raw key 必须等于 metadata key，generation 非递减且同代 sequence 严格递增，否则 500。
- 每个 metadata row Total++；metadata capturedLength<originalLength 即 Truncated；Raw=nil 时 Missing++ 且跳过 record。
- raw timestamp 用于 record；original Length=`max(len(raw.Data),raw.OriginalLength,packet.OriginalLength)`，大于 captured raw 长度也置 Truncated。
- 无匹配 metadata 404；Missing>Total 500；全部无 raw 409；部分缺失允许成功；不能确定 link type 500。
- 文件体只有 global header 和实际 raw records，无 manifest、sidecar、JSON trailer 或文本 summary。

### spool 与资源

`os.CreateTemp(EXPORT_TEMP_DIR,"kubecap-export-*.pcap")`；空目录用 OS temp，Chart 为 `/var/tmp/kubecap/exports`。默认并发 2、单文件 1GiB、全进程 aggregate 2GiB；记账为 24-byte global header + 每 raw record `16+len(raw.Data)`，不含文件系统额外开销。Chart 专用 emptyDir.sizeLimit 等于 aggregate total。

并发或 aggregate 满为 429、Retry-After 1；单文件超限 413；temp/finalize 失败 500；普通 snapshot 查询/迭代/编码失败 503。所有获取 reservation 后的成功/失败路径 close/remove spool 并释放 slot/bytes。

### 成功响应与状态

| 项 | 契约 |
| --- | --- |
| Content-Type | `application/vnd.tcpdump.pcap` |
| Content-Disposition | attachment，`kubecap-<safe session>.pcap`；session 只留 ASCII 字母数字、`-`、`_`，其余换 `_`。 |
| Kubecap-Missing-Packets | 十进制 uint64。 |
| Kubecap-Truncated | `true` 或 `false`。 |
| Content-Length | 完整文件大小。 |
| 400 | 参数缺失/非法、from>=to。 |
| 401/403/503 | 通用 session、Origin/CSRF、SAR 或 Store 安全门。 |
| 404 | `no packets match this export range`。 |
| 409 | 全部无 raw，或 mixed link types；调用方缩小范围/指定 generation。 |
| 413 | 超过单文件 spool limit。 |
| 429 | 并发/aggregate 饱和，Retry-After=1。 |
| 500 | spool/replay/stat 或内部 key/order/coverage/link 不一致。 |
| 503 | 非 exportError 的 snapshot 失败，统一 `export snapshot failed`。 |

只有完整复制成功后写 export audit（identity、namespace、session、missing_packets、truncated）。

来源：`internal/serverapi/export.go`、`internal/storage/clickhouse/query.go`。

## 4.18 React 状态、视图、poll、live、恢复、暂停、导出与失效

### 入口与 API client

`web/src/main.tsx` 挂载 App；生产 `web/embed.go` 嵌入 `dist`。App 可注入 AnalyzerClient 或 preview 数据，preview 无 client 时不访问资源/live。JSON client 使用 same-origin credentials 和 Accept，body 加 JSON Content-Type；非 2xx 转带 status 的 ApiError，优先服务端 error.message，204 为 undefined。

### 主要状态与视图

- LoginForm 是受控 password input，trim 后非空才可提交，pending 防重复；`await onLogin` 完成后无论成功或失败才清空 token。App 保存 AuthSession，但不以 expires 建前端定时器，也不全局把 401 自动登出。
- namespace 草稿与 activeNamespace 分离，只有 Apply filters 生效；真正变化清 Session/resources/messages/export 并推进 namespaceGeneration，away/back 也不会复活旧 continuation。
- workloads 供 PolicyForm datalist，可手输；表单校验 protocol/CIDR/port，空或 0 rate 省略以使用有限默认，始终发送 protocols、空 bpfFilter、snapLen/storeRaw。
- Sessions 每 2000ms 与 workloads/policies/messages 轮询；资源 latest-request-wins，并检查 authGeneration/namespaceGeneration。policy/workload 403 视为可选空面板，不阻塞已授权 Sessions/messages；其他错误显示。
- Session option 保留未知但仍选中的项；只在未选时自动选第一个有 sessionID 的项。policy 创建与表单 success/error/finally 都检查 auth/namespace epoch。

### Packet 查询、排序与表格

普通历史 snapshot 只请求一页 limit=200，不随 2 秒资源 timer 轮询，不提供上/下页控件，也不自动耗尽 cursor；只有 auth、activeNamespace、appliedFilters 或 Session 变化时重新取 snapshot。过滤含 generation、workload、pod、protocol、q、IP/port 方向及 from/to；live 本地时间的 from 为包含下界、to 为排他上界。messages 固定 200，只传 session/generation/protocol/from/to，不继承 workload/pod/IP/port/q。

历史/live/recovery 全部按 `(sessionID,generation,sequence)` upsert 到同一 Map；排序为 timestamp 字符串、generation、sequence，最后保留 5000。旧 snapshot 只合并不删除 live/recovered。query identity 不含 cursor/limit；身份变化清包、暂停、恢复/gap。PacketTable 使用 TanStack Virtual，估算行高 38、overscan 12、initialRect 1000x480；非暂停跟随最新，支持 click/Enter/Space。

### live、pause、reconnect 与 gap recovery

- 未选 Session 时 live idle；wire 支持 packet、batch、gap，batch 按数组顺序展开；非法 JSON 置 error。非当前 Session 或不满足 filters 的 live packet 被丢弃。
- reconnect 为可取消 100ms、200ms、400ms…封顶 2s。首次 open 不补，之后每次成功重连注入 generation=0/from=0/through=MaxSafeInteger 的 full-Session gap，因为 Hub 无 replay。close 清 timer/socket，取消后不再连。
- Pause 只冻结 pausedView，canonical Map 继续收 snapshot/live/recovery，显示 buffered 数；Resume 回最新，查询身份变化解除暂停。
- gap range 双端包含；generation=0 是跨代 wildcard。支持 ranges[] 和旧单 range；旧式显式全零且 lastSequence>0 时按 `[lastSequence,MaxSafeInteger]` 恢复。**但这只是前端按小写字段设计的规范化算法**：当前 Server 的非空 `ranges` 使用大写成员且前端不再回退顶层字段，真实 Hub 单代/多代 Gap 可能错误筛成空恢复；重连注入的无 `ranges` full-Session gap 不经过此缺陷，见第 11.2 节。
- recovery 从 `1970-01-01T00:00:00Z` 到开始恢复时 now，以 limit=1000 耗尽 cursor；range 不传 Server，而在每页后按 Session/ranges/filters 客户端筛选。重复 nextCursor 报错。只有完整成功才合并 collected 与恢复期间 live buffer；后页失败不泄露部分行，保留 Retry。
- 恢复期间 live buffer、collected、canonical display 各最多 5000；queued gap 最多 16，另有 1 outstanding，按 Session/generation/sequence 排序去重；溢出合并成 full-Session reconciliation。失败先重试最早 outstanding。
- “bounded”只指行/queue 内存有界；没有总页数、请求数或 recovery deadline。成功 `N packets loaded` 是有界窗口新增 key 数，不是历史缺口总数。

### 详情、消息与 PCAP

选中 packet 后才取 detail/raw，detail latest-request-wins；403、raw 缺失和非法 base64 各有可见提示。ProtocolTree 默认折叠，合法 byte range 要求 offset 非负整数、length 正整数；HexView 每行 16 bytes、8 位小写 offset、两位 hex、ASCII 32..126，其余 `.`，字段选择同时高亮 hex/ASCII。

消息以 `(sessionID,generation,flowID,messageSequence)` 为 React key，显示 HTTP/DNS 摘要、flow/message/request association、latency、packetSequences 和递归 details；packetSequences 当前只是文本，不可点击跳包。

PCAP 初始范围为最近 15 分钟，未编辑时每次导出重新计算 now-15m..now；只传 namespace/session/当前 generation/from/to。响应 `Kubecap-Missing-Packets` 只接受非负 safe integer，否则按 0；只有 `Kubecap-Truncated: true` 置 truncated。成功后 Blob Object URL 下载，missing/truncated 形成持久警告。export request、authGeneration、Session/namespace 改变共同防止旧响应下载或覆盖新状态。

### 异步失效矩阵

| 异步状态 | 防护 |
| --- | --- |
| 资源轮询/创建后刷新 | authGeneration + namespaceGeneration + latest resource ticket。 |
| packet snapshot | authGeneration + queryGeneration + query identity + pending 计数。 |
| gap recovery | authGeneration + queryGeneration；identity 改变清恢复队列。 |
| packet detail | detailRequest + authGeneration；Apply filters/logout/login 失效。 |
| export | exportRequest + authGeneration；Session/namespace/identity 改变失效。 |
| PolicyForm | authGeneration、namespaceGeneration、activeNamespace 组成 epoch。 |

当前 Session 下拉切换只清 selected，不递增 detailRequest；旧 Session pending detail 可能在新 Session 下重填，见第 11 章 correctness gap。

来源：`web/src/App.tsx`、`web/src/api.ts`、`web/src/types.ts`、`web/src/components`、`web/e2e`。

## 4.19 平台 TLS 续期与 stable→trust→leaves→stable rotation

### 密钥、身份与触发

| 项 | 当前值 |
| --- | --- |
| CA | ECDSA P-256、随机 128-bit serial、CN `KubeCAP platform CA`、10×365 天、NotBefore 回拨 5 分钟。 |
| Agent leaf | `tls.crt/tls.key`，CN kubecap-agent，URI `spiffe://kubecap/agent`，ServerAuth。 |
| Server client leaf | `client.crt/client.key`，CN kubecap-server，URI `spiffe://kubecap/server`，ClientAuth。 |
| leaf 生命周期 | 90 天且不超过 CA NotAfter，NotBefore 回拨 5 分钟。 |
| 续期窗口/频率 | 到期前 30 天；启动 Ensure 一次，之后每小时，单次 10s timeout。 |
| 传输 | TLS>=1.2；Agent RequireAndVerifyClientCert；两端分别精确 VerifyURI。 |

Helm 只声明空 Opaque Secret，Go manager 生成密钥。leaf 缺失、keypair/URI/chain/EKU 无效或进入 30 天窗口均重签；stable 单 CA leaf 续期保留 CA，CA 进入窗口启动 rotation。Secret 更新使用 resourceVersion conflict retry；rollout annotations 记录 phase、CA bundle SHA-256、两张 leaf 组合 SHA-256。每次 sync 先以 GET + Update/roll Agent DaemonSet，再以同样方式处理 Server Deployment；RBAC 虽允许 patch，但当前代码路径不是 Kubernetes Patch。TLS config 不热加载，靠 Pod 读取新 Secret。

### 分阶段 rotation

1. **stable**：无 CA 时生成 CA+两 leaf；稳定态可仅续 leaf。
2. **trust**：生成 new CA/key，`ca.crt=old bundle+new CA`，`ca.key=new key`，旧 leaf 不变；写 Secret 并滚动两端，使 active Pods 同时信任 old/new。
3. 所有目标 active（非删除）Pod 必须 Running+Ready，且 annotations 等于当前 trust fingerprints；目标 workload 没有 active Pod 会停住。满足后签 new-CA 两 leaf，phase=leaves，写 Secret/滚动。
4. **leaves**：等待全部 active Pods Ready 且 leaves fingerprints 一致；再把 ca.crt 缩为 new 单 CA，phase=stable，再滚动。
5. 旧版无显式 phase 的多 CA Secret 按 leaf issuer 推断 trust/leaves，重启从 Secret annotations/data 恢复。旧 CA key 丢失或不匹配时保留可解析旧 trust 并启动 staged replacement。

后台 refresh 失败只记录日志等下一轮，不直接退出进程。真实集群 CA 滚动未在本次最终证据中执行；Go 测试覆盖三阶段、Ready gate、恢复与混合 mTLS handshake。

来源：`internal/platformtls/manager.go`、`cmd/kubecap-server/main.go`、`charts/kubecap/templates/tls.yaml`。

## 4.20 Helm、CLI build、部署、安全、RBAC、NetworkPolicy 与 seccomp

### Chart 资源与镜像

Chart version/appVersion 均 0.1.0，CLI embed 与 standalone Helm 共用。固定资源：两个 CRD、Server SA、TLS Role/RoleBinding、Server ClusterRole/ClusterRoleBinding、空 mTLS Secret、Server Deployment+Service、Agent DaemonSet、Server/Agent NetworkPolicies。可选 TLS Ingress、embedded ClickHouse Service/StatefulSet/PVC/NetworkPolicy。没有 Agent Service、admin metrics Service 或 ServiceMonitor/PodMonitor。

Server/Agent images 默认 `ghcr.io/kubenetworks/kubecap-{server,agent}:latest`、IfNotPresent，tag 可独立配置；latest/独立 tag 不保证一致，运行时 major negotiation 只挡跨 major。纯默认 values 的 `clickhouse.embedded.enabled=false` 且 dsn 空，Server 无可用存储配置，必须选 demo 或 external DSN。

### Pod 安全

- Server：runAsNonRoot，UID/GID/fsGroup=65532，fsGroupChangePolicy=OnRootMismatch；TLS mount 只读，export emptyDir 可写。未显式设置 allowPrivilegeEscalation=false、readOnlyRootFilesystem、cap drop 或 seccompProfile。
- Agent：root、hostNetwork=true 固定、hostPID 默认 true、Linux nodeSelector、容忍全部 taints、automountServiceAccountToken=false，不挂 host `/`。默认 privileged=false，显式 add SYS_ADMIN、SYS_PTRACE、NET_RAW、NET_ADMIN、BPF、PERFMON、SYS_RESOURCE、IPC_LOCK，未 drop ALL。
- `agent.privileged=true` 显著扩大权限并触发安装警告。demo ClickHouse 未设 resources/securityContext，使用 unauthenticated default user，依赖 NetworkPolicy，只适合评估。

### 平台 RBAC

- namespace Role：core secrets get/create/update；apps deployments/daemonsets get/update/patch；core pods get/list。Secret rule 无 resourceNames，是该 namespace secrets 范围。
- ClusterRole：tokenreviews create、subjectaccessreviews create；pods get/list/watch；deployments/statefulsets/replicasets get/list/watch；capturepolicies/capturesessions get/list/watch/create/update/patch/delete 及两者 `/status get/update/patch`。

### NetworkPolicy

- Server ingress：Web 8080 默认允许同 namespace=ingress-nginx 且 Pod name=ingress-nginx 的同一 peer，可改 selectors/allowCIDRs；启用 Ingress 且 selectors/CIDR 全空时 Chart fail。admin 9090 允许同 namespace 任意 Pod。
- Server egress 规则为 OR：同 namespace 任意 Pod（未限 port）、任意目的地 Agent TCP port、DNS 53、TCP 443/6443、ClickHouse native port。
- Agent ingress：同 namespace、匹配当前 release Server labels 的 Pod到 Agent port。Agent hostNetwork 的 NetworkPolicy 执行依赖 CNI，mTLS 是必须保留的最后边界。
- embedded ClickHouse ingress：同 namespace 当前 release Server 到 9000。没有全 namespace default-deny。

### seccomp

Agent 默认 Localhost `kubecap/kubecap-agent.json`，节点必须先安装到 `/var/lib/kubelet/seccomp/kubecap/kubecap-agent.json`，Chart 不写节点文件。profile 默认 SCMP_ACT_ERRNO/errno 1，基于 Moby v27.5.1 allowlist/archMap；setns 由 SYS_ADMIN gate，ptrace/process_vm 由 SYS_PTRACE gate，bpf 由 BPF gate，perf_event_open 由 PERFMON gate。完整规则见 `charts/kubecap/files/kubecap-agent-seccomp.json`。seccomp 不是内核兼容证明。

来源：`charts/kubecap`、`build`、`Makefile`。

## 4.21 Metrics、audit 与运维信号

admin `/metrics` 暴露：

| 指标 | 类型/标签 |
| --- | --- |
| `kubecap_active_captures` | **已声明、生产未接线**：无生产 `SetActiveCaptures` 调用；gauge `{kind,mode}` 不更新，且无预置 label 值，缺失不能解释为零。 |
| `kubecap_packets_received_total` | counter `{mode}`，启动预置 ebpf=0。 |
| `kubecap_packets_written_total` | counter；ingest_written 复用。 |
| `kubecap_packets_dropped_total` | counter `{reason}`：rate/ring_buffer/queue/write/abandoned/other。 |
| `kubecap_ingest_received_total` | ingestion received counter。 |
| `kubecap_ingest_dropped_total` | `{reason}` queue/write/abandoned/other。 |
| `kubecap_ingest_queue_depth` | gauge `{session}`；非 UUID 为 unknown。 |
| `kubecap_clickhouse_batch_size` | **已声明、生产未接线**：无生产 `ObserveClickHouseBatch` 调用；histogram buckets 1/10/100/500/1000/5000/10000 不接收生产观测，不能把零观测当成实际批量。 |
| `kubecap_clickhouse_write_latency_seconds` | **已声明、生产未接线**：同一未调用方法导致默认 buckets 无生产延迟观测，不能据此判断写延迟。 |
| `kubecap_agent_reconnects_total` | **已声明、生产未接线**：无生产 `AgentReconnect` 调用；`{reason}` 允许 stream-error/closed/timeout/configuration/other，但无预置 label 值，序列缺失不是零重连。 |
| `kubecap_agent_fallback_total` | **已声明、生产未接线**：无生产 `AgentFallback` 调用；`{reason}` 允许 btf/kernel/permission/unavailable/unsupported/other，但无预置值，缺失不是零 fallback。 |
| `kubecap_tcpdump_exits_total` | **已声明、生产未接线**：无生产 `TCPDumpExit` 调用；`{reason}` 允许 unexpected/timeout/permission/other，但无预置值，缺失不是零退出。 |
| `kubecap_reassembly_memory_bytes` | 共享逻辑 reservation gauge。 |
| `kubecap_reassembly_limits_total` | `{resource}` connections/memory/flow/other。 |
| `kubecap_websocket_client_queue` | `{session}` 同 Session 全部 client queued events。 |
| `kubecap_websocket_gaps_total` | counter `{session}`。 |
| `kubecap_tokenreview_denials_total`, `kubecap_sar_denials_total` | 无身份/token/payload labels。 |
| `kubecap_clickhouse_accepted_records_total` | `{table}`，成功接受输入行数。 |
| `kubecap_clickhouse_write_calls_total` | `{table}`。 |
| `kubecap_clickhouse_write_attempts_total` | `{table,result}`。 |

除上述标为未接线的六项指标外，表中其余指标存在生产调用路径。`internal/observability/metrics_test.go` 会手工调用 SetActiveCaptures、AgentReconnect、AgentFallback、TCPDumpExit、ObserveClickHouseBatch，只证明渲染、label allowlist 和 bucket 行为，不证明生产 wiring；当前 CI 成功同样不消除这一缺口。

Controller 传 `rate_packet/rate_byte`，但 packets_dropped allowlist 不含这两项，当前都归入 `reason=other`。

Audit 是 stderr slog JSON，msg=`kubecap audit`：`login_failure`（identity/namespace 当前为空）、成功 `policy_change`（identity/namespace/policy/operation）、完整成功 `export`（identity/namespace/session/missing_packets/truncated）。没有成功 login/logout、普通读取或 SAR 拒绝的结构化 audit；不写 token、headers、raw bytes、payload 或后端 error 字段。

来源：`internal/observability/metrics.go`、`internal/storage/clickhouse/store.go`、`internal/controller/agent_client.go`。

# 5. 完整生命周期、顺序流与状态机

本章每一步都按当前实现排序。除特别说明外，Controller 拥有 Session/run 生命周期，Agent coordinator 拥有远端引擎释放，Ingester 拥有已接受输入的最终核算，Server 主进程拥有 Store 最后关闭。

## 5.1 安装、Server 启动与 readiness

**前置条件**：目标 kubeconfig 明确、ClickHouse 地址可用、节点 seccomp 已安装、平台写 Secret 和 rollout 的 RBAC 存在。

1. CLI/Helm 渲染 CRD、RBAC、空 TLS Secret、Server/Agent 与 NetworkPolicy；纯默认无 DSN 会在 Server 启动失败，不会自动选择 demo。
2. Server 加载 Kubernetes config，要求 POD_NAMESPACE，调用 `platformtls.Ensure`（10s），再最多 10s 等待 ca.crt/client.crt/client.key 挂载。
3. Server 打开 ClickHouse，在 30s 内执行 migration；任一 DDL/TTL 失败即启动失败，不开始接流量。
4. 创建 controller manager、Ingester/Hub/Agent client，启动应用/admin listeners 与 controller/certificate workers。
5. `/healthz` 只表示进程处理路径存活；`/readyz` 在共享 3s 内检查 K8s List 和 ClickHouse Ping。失败返回 503，Deployment 不会因单纯进程活着而 Ready。
6. Agent 启动探测 HostInfo、打开 mTLS :9443；其 TCP probe Ready 不证明一次 GetInfo/Capture 成功。
7. 安装期间 `--wait=true` 等待 Helm 资源，但不能替代目标 Session Running、内核矩阵或真实流量验证。

**失败/清理**：启动失败路径用独立 10s bounded Store.Close；不会留下已开始的 capture run。TLS refresh 后续失败只记录，下一次小时循环重试。

## 5.2 登录、请求、logout 与到期

1. 浏览器 POST token 必须先有允许 Origin；非法 body 在限流和 TokenReview 前失败。
2. 合法请求消耗 peer/global 固定窗口额度；超限 429，不调 TokenReview。
3. TokenReview 成功才创建 opaque session/CSRF；失败 401 并写不含 token 的 login_failure。容量满回滚新状态并 429。
4. 后续请求只认 session cookie；mutation 再查 Origin/CSRF，数据请求按用户和 namespace SAR。
5. 固定 8 小时到期或 Server 重启后，请求 401；原 bearer 的提前过期/吊销不会主动终止已建 session。
6. logout 先认证和 CSRF，再只删当前 session；其他 session 不受影响。UI 无论 logout 请求结果如何都使本地身份失效。
7. SAR allow/deny 另有 30 秒缓存；API error 不缓存。WebSocket 握手后不做周期重新认证/SAR，已连接客户端不会仅因 token 到期被主动踢出。

**清理所有权**：SessionStore/CSRF map 在下一次 Put/Get/校验清扫；浏览器持有 cookie，Server 持有身份/CSRF 记录，双方都不持久化 bearer token。

## 5.3 Policy create、update、conflict、delete 与 handoff

1. API 先做 Origin+CSRF 和 `pods/capture`，再 strict JSON/default/validation；未过校验不落 CRD。
2. Create 成功返回 201；AlreadyExists/Conflict 为 409。CLI apply 对任何 409 改走 PUT 同名资源。
3. Update Get 原对象，只替换 spec；workloadRef 改变被拒绝，其他 capture 配置变化后续触发 generation rollover。
4. Policy controller 计算 oldest；新策略若冲突，仅写 Conflict condition，不抓包。选中策略为每匹配 Pod 建/接管 Session。
5. Delete 成功 204；删除中的策略退出 oldest 集合。若**外层 Reconcile**发现 Policy 不存在，它先 controlled stop active run、保留计数，再写 `Pending/PolicyDeleted` 并返回 2 秒 requeue。若**既有 runCapture 循环**自己读到 Policy 不存在，则写同一 Pending/reason，但不执行外层 controlled-stop 分支或 2 秒 RequeueAfter，而是以当前 attempt 调 `sleepReconnect` 并继续该 run。
6. 次老 Policy reconcile 后接管同 Pod Session：保留对象名、UUID、历史计数，改 policyRef/label；同 hash handoff 可恢复而无需制造新 Pod 身份。
7. 若新配置 hash 不同，接管后按第 5.5 节 rollover。Session 无 ownerReference，因此不能依赖 Policy 删除触发 GC。

**失败分支**：`setSessionStatus/updateActiveStatus` 内部使用 RetryOnConflict；初始化和 generation 持久化直接写并把 conflict/其他错误返回，由外层 reconcile 机制处理。普通 API backend 错误映射 503。停止失败置 transportLossUnknown，但不跳过本地 cancel/ingestion drain。

## 5.4 未调度、未就绪 Pod 与正常 capture start

**未调度/未就绪流程**：

1. 空 UID、删除中、空 nodeName 的 Pod 在 Policy controller 被跳过，暂不创建 Session。
2. **外层 Reconcile** 发现已创建 Session 无 Running 普通容器/ContainerID 时写 `Pending/NoRunningContainer`，无同节点 Ready Agent 时写 `Pending/AgentUnavailable`，两者均 2 秒 requeue。
3. **runCapture 循环**处理同类条件时使用 jittered exponential reconnect：首次路径为 Pending，reconnect=true 后为 Degraded；后续 ToCaptureRequest no-container 分支虽回到 Pending，仍不按 2 秒 RequeueAfter。
4. hostNetwork 不等容器/Agent，直接 `Failed/HostNetworkUnsupported`；不抓整个节点。

**正常启动**：

1. 计算默认化 spec hash，先持久化 config annotations，再持久化 status.generation；任一步失败不调用 Agent。
2. 写 `Pending/CaptureStarting`，注册可停止 run。
3. 选择同节点 Agent，建 mTLS，GetInfo 并检查版本；不兼容则 `Degraded/AgentIncompatible`，未发 Capture。
4. 签发 now+5min startDeadline，发 Capture；Stop handle 在发 RPC 前已可调用。
5. Agent 校验 deadline/request/generation，串行等待前任完整 release，再选择引擎。
6. 首 Info 经协议验证后，Controller 才写 Running 和实际 mode/fallback。libpcap 的早 Info 不代表 tcpdump ready。
7. PacketBatch 进入 ingestion，Stats 驱动状态计数；只有 WriteBatch 成功后才 live publish。

**清理**：启动前失败由 Controller 写 condition；Capture 已发出后的失败走远端 Stop+unknown；Agent setup 失败由当前 engine/Manager 回滚 map/TC 或子进程。

## 5.5 配置变更 rollover

1. Controller 发现完整默认化 spec hash 改变，包括 storeRaw 变化。
2. 先 controlled stop 旧 run：独立连接 StopCapture(Gold)，等 Agent active/pending handler release；失败 latch unknown。
3. 本地 cancel 旧 Capture，等旧 stream 和 ingestion final flush 完成，把当前代 counters 合入 finalized totals。
4. 复用已写入且高于 status 的 annotation generation，否则目标 G=status.generation+1；先 metadata 后 status 持久化，两步成功前不调用新 Capture。
5. Agent 同 Session 新 G 必须等旧 handler release 后才可 active；eBPF 还等旧 TC/map/interface ownership 清理，libpcap 等子进程回收。
6. 新 generation 使用新 sequence 序列，从 1 开始；SessionID 和累计计数保留。新 Info 后 Running。
7. 旧代已持久化数据仍可查询；跨代 mixed link types 的 PCAP 需要 generation 缩小范围。

**副作用**：`storeRaw` 切换不 retroactively 改旧 raw；只影响新代写入。没有断流窗口 backfill。

## 5.6 Rollout、Pod replacement 与 deletion

1. 新 Pod UID 匹配 Policy 时创建新 Session/新 UUID；旧新身份永不共用包键。
2. 同名 Pod 已换 UID 时，旧 Session `Completed/PodReplaced`；新 Session 独立启动。
3. Pod 不存在时，主 reconcile 先 controlled stop，再 `Completed/PodDeleted`；run 内发现则为 `Completed/TargetDeleted`。
4. UID 空或 Session node 与当前 Pod node 不同为 `Failed/PodIdentityChanged`，不静默迁移身份。
5. Completed 不因 hash/reconcile 再启动；新流量只能来自新 Session。
6. 旧 Session 不依赖 Pod/Policy owner GC，Controller 负责终态和 run 清理；CR 对象本身保留供历史查询。

## 5.7 Agent replacement/restart 与 stale TC

1. Agent Pod 删除使 Capture 断开；Session 进入 Degraded/重连，旧 ingestion 先终止。
2. 新同节点 Agent 必须 Running、Ready、有 PodIP 且 label 匹配；选择后 GetInfo/version gate。
3. 新 Agent Manager 初始化遍历 TC filters，只清精确 `kubecap` 名的自有 stale filters，不删外部 filters/qdisc。
4. Controller 等旧 run 结束、持久化更高 generation 后再 Capture；同一 Agent 内的 coordinator/TC ownership 再阻止同 Session 双代并行，不能把进程内 coordinator 当成跨 Agent 分布式锁。
5. 恢复后不补抓断连窗口；新 Info 后 Running，unknown bit 若已置位则保留。
6. Agent 进程 SIGTERM 时启动 gRPC `GracefulStop`，它停止接受新工作并等待 active Capture RPC，**不会主动取消这些 RPC**。若活跃 Capture 使等待耗尽共享 10 秒预算，随后 `server.Stop()` 强制取消流，libpcap 才经 stream cancel/stdout close/Wait 回收 tcpdump；共享 eBPF Close 只获得剩余预算，可能立即报告超时。

## 5.8 eBPF capability fallback 与 late failure

1. 请求先经模式矩阵；raw BPF、full packet、snap>2048、非 any 在 auto 直接选 libpcap，显式 ebpf 则拒绝。
2. auto 普通配置先选 eBPF。BTF/定位/map/TC 等初始 setup 产生 CapabilityError 且尚未发任何事件时，Composite 记录 fallbackReason 并运行 libpcap。
3. 回退后由 libpcap 发自己的 Info；Session 显示实际 libpcap，不是同时 Running 两个引擎。
4. 显式 ebpf、libpcap 不可用、context 取消、普通错误或已经发出任何事件均不回退。
5. eBPF 发出 Info 后发生 ring/read/clock/detach 等 late failure，Manager/流进入错误；Controller 重连新代，不启动同代 libpcap。
6. detach/rollback 失败使共享 Manager sticky terminal，影响该 Agent 后续 eBPF；需要修复主机/TC 状态并重启或替换 Agent，不能把它当 capability fallback。

**清理所有权**：Composite 只决定引擎；Manager 负责 eBPF attach/map/readers，libpcap Engine 负责子进程；RPC coordinator 负责跨代串行。

## 5.9 Disconnect/reconnect、pre-Info 与 controlled stop

**断连**：

1. stream error/EOF 后停止向当前 ingestion 生产；非预期错误 latch unknown，普通 EOF 只记 AgentStreamEnded。
2. 等旧 stream/ingestion channels 完全结束，finalized counters 合并。
3. 以 250ms 起步、5s 封顶、向下 50% jitter 退避；持久化新 generation 后重连。
4. 不重放 gRPC、不补抓历史。浏览器随后靠 WebSocket reconnect/full-Session reconciliation 查询已持久化部分。

**pre-Info**：

1. Stop registrar 在 Capture 发出前安装，因此初始 Recv 阻塞不构成不可停止窗口。
2. Pod 删除等停止调用独立 StopCapture，取消 Agent pending/active 并等 release，再本地 cancel。
3. Capture 已发出但首 Info 失败，Controller 无论 Stop 成功与否都 latch unknown；返回/写状态后完成本地 teardown 和 ingestion drain。
4. Capture 尚未发出的 GetInfo/版本失败没有引擎可清，不自动置 unknown。

**controlled stop**：只有 canonical cancellation-only 且无 discarded/cleanup/Stop 错误才算已完整核算。带 `transport delivery unknown` 的 Canceled 仍是不可判定，不被 UI 当零损失。

## 5.10 Ingestion overload、ClickHouse outage 与 recovery

1. Agent 自身包/字节 bucket、ring 和 256 subscriber queue先形成有界损失；Stats 周期上报。
2. Server 每 Session ingestion 满时丢新包、QueueDropped++、OnQueueDrop 标 Degraded；不会无限阻塞 Agent。
3. ClickHouse 暂时错误按每表最多 5 attempts 和 25..200ms backoff 重试；重试复用 key。
4. 整批仍失败时，当前批、queue 和随后 input drain 都计 WriteDropped；不 publish 失败批，Controller 以 IngestionFailed 重连新代。
5. 三表可能部分提交，因此 dropped 表示未获整批确认；恢复后 canonical query 去重，不靠 merge。
6. ClickHouse 恢复后 readiness Ping 恢复，新的写批 Written 增长且 HTTP 可查；旧断流窗口无 backfill。
7. 持续过载允许 rate/ring/queue/write loss，但 MUST 保持内存/队列有界、计数可见、恢复后可写；不允许静默缺口或失控重试。

**清理**：writer error 由 Ingester cancel producer、drain input 并核算；Controller 拥有新代重建；ClickHouse 管理员负责数据库恢复，Server 不删除部分行。

## 5.11 Browser subscribe、reconnect、pause 与 gap recovery

1. 选择 Session 后，浏览器以同源 ws/wss、namespace/session 和显式 Origin 握手；Server 认证、SAR、检查 Session membership。
2. live 只含持久化成功且脱敏的包；packet/batch 按序 upsert，慢客户端队列溢出收 Gap。
3. 设计上 Gap 按 ranges 入 outstanding/queue，浏览器从 epoch 到 now 用 HTTP cursor 扫描并本地筛选，不在 SQL 传 range。当前真实 Hub Gap 的嵌套大写成员与浏览器小写读取不一致，非空 ranges 又无顶层回退，因此该步骤对单代/多代 compacted Gap 可能错误完成为空；这不是已通过的真实链路保证，见第 11.2 节。
4. 全部页成功才合并 recovered 与恢复期间 live；失败保留 Retry，先重试最早 gap。queued gap 溢出转 full-Session reconciliation。
5. WebSocket 非首次 open 自动注入 full-Session gap，因为 Hub 无 replay；reconnect backoff 100ms 至 2s。
6. Pause 冻结 pausedView，后台 Map 仍更新；Resume 显示最新。Apply filters/身份变化清暂停和恢复状态。
7. 浏览器关闭/Session 切换关闭 socket/timer；Server unsubscribe 关 channel。Server 端认证只在握手，浏览器身份失效由前端 epoch 防旧响应。

## 5.12 History、raw 与 PCAP

1. packets/messages 查询默认最近 15 分钟、200 行；namespace 强制进入 SQL 候选和 canonical selected_packets。
2. packet detail 先以授权 namespace 找 canonical metadata；无 viewpayload 返回脱敏详情，有权限才 ReadRawPacket。
3. raw 缺失/TTL 过期不影响 metadata 200；孤儿 raw 不可读，其他 raw 错误 500。
4. PCAP 要求显式范围和 viewpayload/CSRF；Store 单查询 LEFT JOIN 保留 missing metadata。
5. Server 完整 spool/校验后才 200，缺 raw 跳过并计 Missing，截断置 Truncated；mixed links/全缺 raw 为 409。
6. 下载完成才写 export audit；复制失败 abort。临时文件和 reservation 在所有已获取后的路径释放。
7. UI 普通 packet/message 查询没有完整分页；只有 gap recovery 自动耗尽 cursor。

## 5.13 Leaf renewal 与 CA rotation

1. 每小时 Ensure 验证 CA/leaf/key/URI/EKU/chain；距到期 30 天触发。
2. 仅 leaf 到期时 stable 保 CA，重签两 leaf，更新 fingerprint annotations，先 Agent 后 Server rollout。
3. CA 到期时进入 trust，保留旧 leaf、发布 old+new CA bundle，滚动并等待全部目标 active Pods Ready/fingerprint 匹配。
4. 进入 leaves，签 new CA leaves，再滚动并等 Ready/fingerprint 匹配。
5. 回 stable，ca.crt 只留 new CA，再滚动；旧 CA 信任被移除。
6. 任一 gate 不满足就停当前 phase，下小时/重启从 Secret 恢复；不跳过 trust 直接切 leaf。
7. 后台失败只记日志；调用方需观察 Pod Ready、证书 NotAfter 和 rollout annotations。真实集群 rotation 仍 NOT VERIFIED。

## 5.14 Server 与 Agent shutdown

**Server**：

1. SIGINT/SIGTERM 或 application/admin/manager 任一返回触发派生 context cancel。
2. 在共享 10s 总预算内并行 application.Shutdown 和 admin.Shutdown。
3. 等 application/admin/controller workers 全退出；Controller stopAll 先远端 Stop，再 cancel，ingestion 可做 10s coordinated final flush。
4. workers 全退出后才 Store.Close，避免最终 batch 与 close 竞争。超时组合错误返回；未写入数据按 abandoned/drop 可见。
5. 内存 browser sessions 不持久化，重启后用户重新登录。

**Agent**：

1. signal 或 gRPC Serve 返回后进入共享 10s 总预算。
2. 先启动 `GracefulStop`：它阻止新工作并等待 active Capture RPC 完成，不取消这些 RPC。活跃 Capture 可持续占满共享预算；超时则调用 `server.Stop()` 强制取消 in-flight RPC，并等 graceful goroutine。
3. 强制 Stop 后的 stream cancel/stdout close/Wait 驱动 libpcap 子进程清理；随后在剩余预算内关闭共享 eBPF Engine，预算耗尽时可立即报告 Close 超时。
4. Serve、graceful、Engine.Close 错误 join；sticky terminal 可导致错误退出。

## 5.15 Upgrade、uninstall 与 ClickHouse retention

1. CLI install 对已存在 release 走 Helm Upgrade；镜像真实版本仍由 ldflags/GetInfo 决定。
2. TLS manager 可恢复旧 phase；Chart Server 必须保持单副本。升级只自动 CREATE IF NOT EXISTS 和 MODIFY TTL，不迁移旧列/ORDER BY。
3. Server/Agent 混合 major 在 Capture 前失败；同 major 被认为兼容，但这不是完整 SemVer 兼容承诺。
4. `kubecap uninstall --yes` 等 Helm 删除成功后只删两个 KubeCAP CRD；失败则不删 CRD。release 已删而 CRD 删除失败会返回部分完成错误。
5. uninstall 不删 embedded ClickHouse StatefulSet 创建的 PVC、ClickHouse 数据或 namespace；standalone helm uninstall 还按 Helm crds/ retention 保留 CRD。
6. ClickHouse TTL 继续按 eventTime/messageTimestamp 删除行；raw/metadata 保留期独立。管理员必须显式审查、备份、迁移或清理 retained PVC/外部数据。
7. 真实集群 uninstall 没有最终执行证据，状态为 NOT VERIFIED。

## 5.16 Session 状态机汇总

```text
Pending --可信首 Info------------------------------> Running
外层 Reconcile --无容器/无 Agent/策略删除-----------> Pending + 2s RequeueAfter
runCapture --策略删除-------------------------------> Pending + jittered reconnect sleep
runCapture --无容器/无 Agent，reconnect=false--------> Pending + jittered reconnect sleep
runCapture --无容器/无 Agent，reconnect=true---------> Degraded + jittered reconnect sleep
Pending/Running --流、ingest、K8s、兼容性失败------> Degraded
Degraded --持久化新 generation + 可信 Info---------> Running
Running/Degraded --Pod 删除或同名 UID 替换---------> Completed
Pending/Running/Degraded --非法配置/hostNetwork/
                           Pod 身份改变------------> Failed
Completed --任何 reconcile--------------------------> Completed（终态）
Failed(同 hash 配置终态) ----------------------------> Failed（配置改变才解锁）
```

任何 phase 转换都不清 `transportLossUnknown`；Running 只表示可信 Info 后的运行状态，不是“从创建起无损”的证明。

# 6. 标识符、键、顺序、公式与不变量

## 6.1 标识符和唯一键

| 对象 | 标识/唯一性 |
| --- | --- |
| CaptureSession | 新 Pod UID -> 新 UUID SessionID；同 Pod 配置变化/重连复用 UUID。UUID 永不重用。 |
| Packet | 唯一业务键 `(sessionID,generation,sequence)`；每代 sequence 从 1，跨代可重复。 |
| Protocol message | 唯一业务键 `(sessionID,generation,flowID,messageSequence)`；messageSequence 每 flow 递增。 |
| Message 触发包 | `sequence` 是使消息完成的 packet sequence；packetSequences 另存全部关联包。 |
| Flow | transport + canonical endpoint 对生成 FNV-64a FlowID；flow state 是 Session/generation 处理上下文，不能脱离 Session 解释。 |
| Packet DTO id | RawURL-base64(`session:generation:sequence`)；Detail 还强制授权 namespace。 |
| Config | SHA-256(JSON(完整默认化 CapturePolicySpec))；configurationVersion 不等于 Kubernetes metadata.generation。 |
| Agent replay | Session 内 latest generation + 10min tombstone；过期后的长期安全依赖 UUID 不复用。 |

### Generation 持久化公式

令 `P=status.generation`，`R=annotation config-generation` 中有效且大于 P 的值：

```text
hash 改变：               G = R（存在时），否则 P+1
hash 不变且 reconnect：    G = R（存在时），否则 P+1
hash 不变且非 reconnect：  G = R（存在时），否则 P
初始正常状态：             P=0、无 hash annotation，因此 G=1
```

任意 hash、generation annotation 或 status generation 不一致都会触发修复写入。先 ordinary Update 记录 hash/G 意图，再 Status().Update G；两步均成功前不调用 Agent。即使等待期间 hash 再改变，也复用已经记录的 R 修复未完成 status，不额外跳代。旧 run 在此过程前已停止并完成计数合并。

## 6.2 顺序规则

1. 同 Session 新代必须等旧 Capture handler、engine 和 ingestion 完全终止；Agent coordinator、eBPF ownership 与 Controller run 三层防止双引擎/双流。
2. eBPF 在内部 queue 前分配 sequence；libpcap 在限速前分配。queue/rate loss 可留下序号洞；eBPF 内核过滤和 ring reserve 失败尚未分配用户态 sequence。
3. 包查询按 `(eventTime,sessionID,generation,sequence)` ASC；cursor 是四元组严格大于。
4. 消息查询按 `(messageTimestamp,sessionID,generation,flowID,messageSequence)` ASC。
5. raw stream 按 `(generation,sequence,eventTime,sessionID)` ASC；export 按 packet 同四元组顺序，同代 sequence 必须严格递增。
6. live 同 Session 保持 PublishBatch 输入顺序并切 64；Gap 的 ranges 按 generation 升序，范围双端包含。
7. ClickHouse 写入固定 packets -> raw -> messages；发布固定发生在整个 WriteBatch 成功之后。

## 6.3 Ingester 每代公式

```text
I.Dropped  = I.QueueDropped + I.Abandoned + I.WriteDropped
I.Received = 从 Agent packets input 实际取出的包数
I.Persisted = WriteBatch 整体成功后确认的 packet 数
I.Published = WriteBatch 成功并调用 Hub.PublishBatch 后的 packet 数
```

稳定且无未决写时，Ingester 自身满足：

```text
I.Received = I.Persisted + I.Dropped
成功路径 I.Published = I.Persisted
```

失败批绝不 publish。三表非原子意味着 I.Persisted 是逻辑确认，不是“失败时数据库绝无部分行”的反证。

## 6.4 Session 跨代公式

当前代有最近 Agent Stats `A` 时：

```text
agentDropped   = A.RateDropped + A.RingBufferDropped + A.QueueDropped
currentReceived = I.Received + agentDropped
若 hasAgentStats 且 A.Received > currentReceived：
    currentReceived = A.Received
currentWritten = I.Persisted
currentDropped = I.Dropped + agentDropped
```

无 Agent Stats 时 agentDropped=0、currentReceived=I.Received。跨代：

```text
status.received = finalized.received + currentReceived
status.written  = finalized.written  + currentWritten
status.dropped  = finalized.dropped  + currentDropped
status.transportLossUnknown = 历史值 OR 当前 run.unknownLoss
```

PacketRateDropped/ByteRateDropped 是 RateDropped 的细分，不再次相加；A.Sent 不进入 Session 公式。active counters 主要在 Stats、phase 变化和显式 reconcile 时写 status，不是每批同步。

## 6.5 强等式不成立的位置

- **Controller 层不保证** `Received=Written+Dropped`：A.Received 的 max 规则可暴露无法细分的传输/时序差额。
- `Agent.Sent` 只是成功写引擎输出 channel，不等于 Controller 收到，更不等于 ClickHouse written。
- eBPF/libpcap 的 Received、RingBufferDropped 观测点不同，不能用 `Received-Sent` 推导全网卡丢包。
- Gap envelope 内的整数不保证都曾出现；rate/queue 本身可产生 sequence 洞。
- `lastSequence` 只是跨代最大 through alias，多代在设计上必须读 ranges；当前嵌套字段大小写缺陷意味着真实 Hub 多代 ranges 尚不能被浏览器正确消费，见第 11.2 节。
- raw TTL 与 metadata TTL 不同，因此 packet 存在不蕴含 raw 存在。
- `accepted_records_total` 含重复写接受，不等于唯一行数；ReplacingMergeTree 后台 merge 不保证及时去重。
- live `livePackets`、持久化 delta 和 API/UI counters 只有在明确相同测量边界、无允许损失的验收条件下才要求相等，不是任意时刻的分布式强一致。

## 6.6 必须保持的系统不变量

1. **跨 generation 唯一性**：任何读取、去重、恢复都使用完整包键或消息键，不能只用 sequence。
2. **无 dual engines**：同 Session successor 必须等 predecessor release；Composite 发事件后不回退。
3. **persistence-before-publish**：WriteBatch 未整体成功不得 Hub.PublishBatch。
4. **非事务多表限制**：write loss 是保守确认口径；所有生产读取/raw/export 显式 deterministic canonicalization。
5. **粘滞 unknown**：transportLossUnknown 一旦置位，重连、Running 和新 generation 都不清除。
6. **有界输入损失核算**：所有已 Received 但未确认持久化的 input/current batch/queue 必须归 QueueDropped、WriteDropped 或 Abandoned。
7. **应用失败不抹基础包**：重组超限/malformed suffix 可 disable 应用流，但已完成消息和基础 packets/raw 保留。
8. **PCAP 不提交假成功**：完整 spool/校验前不写 200；缺 raw metadata 参与 Missing，文件体只含实际 raw。
9. **授权先于后端**：SAR fail closed，namespace 是数据库查询条件，不能只靠 UI 隐藏。
10. **主机网络不被误抓**：hostNetwork 目标拒绝，Agent hostNetwork 只是部署需求，不扩大目标语义。

# 7. 配置、默认值与固定限制

## 7.1 可配置 Server 环境变量（完整）

| 环境变量 | 默认/必填 | 语义 |
| --- | --- | --- |
| `POD_NAMESPACE` | **必填** | TLS Secret、默认 workload/agent namespace；空即失败。 |
| `POD_IP` | **实际必填** | admin bind IP；空/非法失败。 |
| `POD_NAME` | Chart 注入 | 当前 Server 源码未读取。 |
| `TLS_SECRET` | `kubecap-mtls` | 平台 CA/leaf 共用 Secret。 |
| `SERVER_NAME` / `AGENT_NAME` | `kubecap-server` / `kubecap-agent` | 滚动 Deployment/DaemonSet 及 Ready gate 名称。 |
| `TLS_DIR` | `/etc/kubecap/tls` | 读取 ca/client keypair。 |
| `AGENT_NAMESPACE` | `POD_NAMESPACE` | 查询 Agent 的 namespace。 |
| `AGENT_PORT` | `9443` | 正整数，NewAgentClient 再限 1..65535。 |
| `ALLOWED_ORIGINS` | 空 | 逗号分隔、trim；空时仍可同源。 |
| `SECURE_COOKIES` | `false` | ParseBool；TLS proxy 路径必须 true。 |
| `ADMIN_PORT` | `9090` | 正整数；内部 AdminAddress 非法值回退 9090。 |
| `LOGIN_PER_PEER_PER_MINUTE` | `10` | 正整数固定窗口额度。 |
| `LOGIN_GLOBAL_PER_MINUTE` | `100` | 正整数固定窗口额度。 |
| `INGEST_QUEUE_SIZE` | `10000` | 正整数，每 Session queue packets。 |
| `CLICKHOUSE_BATCH_SIZE` | `5000` | 正整数 packets。 |
| `CLICKHOUSE_BATCH_INTERVAL` | `500ms` | ParseDuration；Ingester 对非正值回默认。 |
| `LIVE_QUEUE_SIZE` | `256` | 正整数，每 WebSocket client events。 |
| `EXPORT_CONCURRENCY` | `2` | 正整数，进程级并发。 |
| `EXPORT_SPOOL_LIMIT` | `1Gi` | Kubernetes quantity，正的整字节。 |
| `EXPORT_TOTAL_SPOOL_LIMIT` | `2Gi` | 正整字节且 >= per-file。 |
| `EXPORT_TEMP_DIR` | 空（OS temp） | trim；Chart 设置专用目录。 |
| `CLICKHOUSE_DSN` | 与 ADDRESS 二选一 | url.Parse 后仅强制 scheme=`tcp` 和非空 Host，可含 `/database` 和 userinfo；代码不显式要求 port，故 `tcp://host` 也被接受并把 Host 传给 driver，尽管错误文案写 `tcp://host:port`。 |
| `CLICKHOUSE_ADDRESS` | 无 | DSN 空时使用；两者皆空失败。 |
| `CLICKHOUSE_DATABASE` | `kubecap` | DSN path 非空时覆盖。 |
| `CLICKHOUSE_USERNAME` / `CLICKHOUSE_PASSWORD` | 空 | 非空 env 优先 DSN userinfo。 |
| `CLICKHOUSE_METADATA_TTL` | `168h` | 正且整小时。 |
| `CLICKHOUSE_RAW_TTL` | `24h` | 正且整小时。 |

`KUBECAP_VERSION` 不是运行时配置。Server Kubernetes config 由 controller-runtime GetConfig 加载。应用 listen 仅 flag `--listen=:8080`，不是 env。

## 7.2 可配置 Agent 环境变量（完整）

| 环境变量 | 默认 | 语义 |
| --- | --- | --- |
| `TLS_DIR` | `/etc/kubecap/tls` | 读取 `ca.crt,tls.crt,tls.key`。 |
| `PROC_ROOT` | `/proc` | target locator proc root。 |
| `NODE_NAME` | 空 | HostInfo 节点名，Chart 从 spec.nodeName 注入。 |

Agent listen 仅 flag `--listen=:9443`。不支持 env 覆盖 BTF 路径、工具路径或链接版本。`CLICKHOUSE_SKIP_USER_SETUP=1`、`CLICKHOUSE_DB` 只属于 demo ClickHouse 容器，不是 Agent/Server 配置。

## 7.3 Helm values 汇总

| value | 默认 |
| --- | --- |
| `server.replicas` | 1，其他值 Chart fail |
| `server.image.repository/tag/pullPolicy` | `ghcr.io/kubenetworks/kubecap-server` / `latest` / `IfNotPresent` |
| `server.service.port` / `server.adminPort` | 8080 / 9090 |
| `server.loginPerPeerPerMinute` / `loginGlobalPerMinute` | 10 / 100 |
| `server.resources.requests` | 100m / 128Mi |
| `server.resources.limits` | 1 CPU / 1Gi |
| `server.ingest.queueSize/batchSize/batchInterval/liveQueueSize` | 10000 / 5000 / 500ms / 256 |
| `server.exports.concurrency/spoolLimit/totalSpoolLimit/tempDir` | 2 / 1Gi / 2Gi / `/var/tmp/kubecap/exports` |
| `agent.image.repository/tag/pullPolicy` | `ghcr.io/kubenetworks/kubecap-agent` / `latest` / `IfNotPresent` |
| `agent.port` / `privileged` / `hostPID` | 9443 / false / true |
| `agent.capabilities` | SYS_ADMIN,SYS_PTRACE,NET_RAW,NET_ADMIN,BPF,PERFMON,SYS_RESOURCE,IPC_LOCK |
| `agent.seccompProfile.type/localhostProfile` | Localhost / `kubecap/kubecap-agent.json` |
| `agent.resources.requests` | 50m / 64Mi |
| `agent.resources.limits` | 500m / 256Mi |
| `clickhouse.embedded.enabled/storage/image` | false / 20Gi / `clickhouse/clickhouse-server:25.8` |
| `clickhouse.dsn/credentialsSecret/database` | 空 / 空 / kubecap |
| `clickhouse.metadataTTL/rawTTL` | 168h / 24h |
| `ingress.enabled/tls/className/host` | false / true / 空 / 空 |
| `ingress.annotations/tlsSecret` | `{}` / `kubecap-ingress-tls` |
| `networkPolicy.enabled` | true |
| `networkPolicy.ingressNamespaceSelector` | `kubernetes.io/metadata.name=ingress-nginx` |
| `networkPolicy.ingressPodSelector` | `app.kubernetes.io/name=ingress-nginx` |
| `networkPolicy.allowCIDRs` | `[]` |

credentialsSecret 含 `username`、`password` keys。启用 Ingress 时 tls 必须为 true 且 host 必填。CLI install 只通过重复 `--set` 修改 values；standalone Helm 可使用其自身标准 values 功能。

## 7.4 固定 Agent/RPC 常量（非 env 配置）

| 项 | 固定值 |
| --- | ---: |
| 结构化过滤每类 list | 16 项 |
| eBPF snapLen | 64..2048；0/>2048 属 libpcap-only |
| eBPF sessions map / ring | 1024 entries / 16 MiB |
| eBPF config ABI / ring header / max data | 816 / 45 / 2048 bytes |
| eBPF subscriber queue / RPC engine event queue | 256 / 256 events |
| RPC PacketBatch | 256 packets，约 3 MiB serialized event，10ms partial flush |
| gRPC 默认 receive limit | 4 MiB（未自定义） |
| 周期 Stats / 终止 Stats 写预算 | 5s / 10s |
| Capture start TTL / Agent 最大未来 deadline | 5min / 10min |
| generation replay shield | 10min、4096 Session records |
| Agent 进程总清理预算 | 10s，GracefulStop 与 eBPF Close 共享 |
| target/tcpdump stderr | 64 KiB |
| TLS | 最低 1.2；leaf 90d、CA 10×365d、renew 30d、Ensure hourly/10s |

## 7.5 固定 ingestion/live/reassembly/auth/HTTP 常量

| 项 | 固定值/说明 |
| --- | --- |
| Ingester 默认回退 | queue 10000、batch 5000、500ms；生产可由第 7.1 节 env 改 |
| coordinated final flush | 生产 10s；最后 pumpDone 无独立额外 timeout |
| Live Hub | 10000 clients；chunk/batch 64 packets |
| WebSocket | write 10s、ping 50s、pong/read 60s、read limit 1024、buffers 4096/4096 |
| Reassembly | per-flow 1 MiB、Server-global 512 MiB、65536 connections、idle 2min |
| Connection tracker | 每 Session 65536 SYN orientation entries |
| Correlation | 每 flow 128 outstanding HTTP、256 outstanding DNS |
| Auth session | 8h、全局 4096、每 user 128；32-byte random ID |
| CSRF map / SAR cache | 4096；SAR 每 user 512、TTL 30s |
| Login peer map | 1024 新地址、1min 固定窗口、429 Retry-After 60s |
| HTTP 应用 | ReadHeader 5s、Idle 90s；admin ReadHeader 5s |
| HTTP 查询 | 默认 15min/200，max1000；Store 独立默认 100 |
| Request bodies | policy 1 MiB、login 16 KiB |
| CLI direct HTTP | 10s total、2MiB response；forward ready/close 各 10s |
| Server readiness/migration/shutdown | 3s / 30s / 共享 10s |
| PCAP file | classic PCAP、24B global header、1MiB file snaplen |
| Browser | poll 2s、普通页 200、恢复页 1000、canonical/buffer 各 5000、queued gaps 16、reconnect 100ms..2s |

这些默认值是资源边界，不是容量或 HA 保证。可配置项与固定常量必须按上表区分，不能通过未列出的 env/flag 推断可调。

# 8. 安全威胁模型

## 8.1 资产与攻击面

| 资产/攻击面 | 威胁 | 当前控制 |
| --- | --- | --- |
| Kubernetes bearer token | 登录窃取、日志泄露、持久化 | 只在 16KiB body 发同源；TokenReview 后不保存；HttpOnly opaque cookie；audit/error 不含 token。 |
| opaque session/CSRF | XSS/CSRF、跨站请求、会话固定 | 随机会话、SameSite=Strict、Secure on TLS、双 CSRF、显式 Origin、8h 过期、有界内存。 |
| namespace 流量 | 越权读取、修改策略 | 每个 API 服务端 SAR；namespace 下推查询；live membership 检查；授权错误 fail closed。 |
| HTTP target/header/body/raw | 凭据/隐私泄露 | viewtraffic 动态脱敏；viewpayload 独立；live 永远脱敏；raw 默认 24h TTL。 |
| PCAP | 批量敏感数据外泄、跨站下载 | viewpayload+CSRF；Origin 或 same-origin fetch metadata+Referer；成功 audit；no-store。 |
| Server 高权限 SA |  confused deputy | 不直接信任用户请求中的权限；以用户身份做 SAR；普通用户不获 CRD 写权限。 |
| Agent 主机权限 | 主机/其他 Pod 流量被读取 | 固定 Server URI mTLS、NetworkPolicy、最小显式 capability 集、seccomp；不支持 hostNetwork 目标。 |
| TC/eBPF 对象 | 任意 BPF 注入、破坏 CNI | 只加载嵌入二进制的仓库构建对象；无用户 BPF bytecode API；只管理精确 kubecap filters，TC_ACT_OK。 |
| tcpdump 过滤器 | shell 注入、资源滥用 | `exec.Command` 逐项参数和 `--`，不经 shell；stderr 64KiB；结构化列表有界。raw BPF 语法由 tcpdump 检查。 |
| ClickHouse 查询 | SQL 注入、跨 namespace 数据 | named parameters，固定查询模板，无任意 SQL；canonical selected packets 强制 namespace。 |
| TLS 私钥/CA | 冒充 Agent/Server、轮换中断 | Kubernetes Secret、ECDSA、固定 URI/EKU、resourceVersion retry、stable/trust/leaves/stable Ready gates。 |
| WebSocket/live | 慢客户端内存耗尽 | 每 client 256 events、Hub 10000、压缩 gap、write/ping/pong deadlines、read limit。 |
| Ingest/reassembly/export | 资源耗尽、磁盘耗尽 | 有界队列/batch/retry、共享逻辑预算、连接/关联上限、export 并发/单文件/总量 reservation 与 emptyDir cap。 |
| admin metrics | 未授权观测/标签泄露 | 独立 PodIP listener 和同 namespace NetworkPolicy；无身份/token/payload labels；部署者必须限制网络。 |
| demo ClickHouse | 未认证数据库被访问 | 单副本 demo 仅靠 NetworkPolicy；生产 SHOULD 使用 authenticated external ClickHouse。 |

## 8.2 RBAC 授权矩阵

| 操作 | capture | viewtraffic | viewpayload | 额外 apps 权限 |
| --- | --- | --- | --- | --- |
| 创建/更新/删除 Policy | 必须 | 不要求 | 不要求 | 无 |
| 列 Policy/Session | 否 | 必须 | 不隐含 | 无 |
| 列 workloads | 否 | 必须 | 不隐含 | deployments/statefulsets get+list 全部必须 |
| packets/messages 脱敏 | 否 | 必须 | 否 | 无 |
| packets/messages full details | 否 | 必须 | 必须 | 无 |
| packet rawBase64 | 否 | 必须 | 必须 | 无 |
| live | 否 | 必须 | 不检查，始终脱敏 | 无 |
| PCAP | 否 | 不额外检查 | 必须 | 无 |

所有自定义 verbs 都是 namespaced core `pods`。用户直接 CRD 权限不应替代 Server API，因为直接写校验更弱且绕过 SAR 自定义语义。

## 8.3 Token、cookie、Origin 与 CSRF 限制

- token 不放 URL、localStorage 或 audit；登录响应不回显。CLI token 文件应权限 0600，文件优先于 env，错误中已知 token 替换 `[REDACTED]`。
- cookie 仅 Path=/，SameSite=Strict；session HttpOnly，CSRF cookie必须可被前端读取但不能作为唯一证明。Ingress 必须配置 SECURE_COOKIES=true 和精确 https ALLOWED_ORIGINS。
- Server 不信 forwarded proto/IP；部署者必须保证代理不会覆盖 req.Host 形成非预期 origin，并理解 RemoteAddr 限流共享。
- 登录、policy mutation、logout、WebSocket 必须显式 Origin。PCAP 无 Origin 的 fallback 必须同时满足 same-origin Sec-Fetch-Site、合法 Referer 和 CSRF。
- 8h session 不跟随 bearer expiry/revoke；SAR 缓存 30s；WebSocket 不周期复核。这些是当前风险窗口，不是永久会话能力。

## 8.4 mTLS 与网络安全

Server 验证 Agent leaf 的 CA、ServerAuth 和精确 `spiffe://kubecap/agent`；Agent 要求 client cert、验证链/ClientAuth 和精确 `spiffe://kubecap/server`。动态 Agent Pod IP 不进入证书。CA/leaf 私钥只在 Secret，测试/CI 不上传 PEM、kubeconfig、token 或 PCAP。

**Agent 授权是 delegated authorization**：它只验证调用者持有共享的 Server client credential 及固定 URI，不执行 TokenReview/SAR，不识别终端用户，也不校验用户/namespace/Policy 是否有权访问请求中的 `pod_uid/container_id`。所有用户、namespace 和工作负载授权 MUST 在 Server 完成。该共享 client credential 一旦泄露，攻击者可在网络可达且请求结构有效的前提下冒用 Server 调用 Agent，影响 Agent 主机权限可及的**所有目标 namespace**；NetworkPolicy、mTLS Secret 保护、续期/rotation 和 Server 本身防护因此属于同一跨 namespace 安全边界。

Agent hostNetwork 使部分 CNI 的 NetworkPolicy 无效，因此 mTLS 必须始终启用。Server NetworkPolicy 不是全集群 default-deny，且 egress 有任意目的地端口规则；需要更严格组织策略时由平台管理员补充。

## 8.5 内容脱敏与审计

数据库 MAY 保存 full target/headers/body/raw，授权边界在 API 序列化之前。无 viewpayload 的 details 递归移除敏感 key/header，target 去 query/fragment/userinfo，malformed fail closed。基础 packet Summary 从网络元数据生成，不包含应用 target/payload。

Audit 只记录登录失败、成功策略变更、完整成功导出；不含 bearer、私钥、payload、完整敏感 headers 或 SQL 错误。当前没有成功 login/logout、普通读取和 SAR 拒绝的 audit，这是可见性限制。

## 8.6 资源耗尽控制与剩余风险

- Agent 内核/用户态队列、RPC event/batch、tombstone 均有界；超容量拒绝或计数丢弃。
- Ingester 每 Session queue、ClickHouse batch/retry、共享 reassembly budget、connection/correlation slots 有界。
- 登录、session、CSRF、SAR cache、peer map 有界并 lazy sweep；过期清理依赖后续调用。
- export 有进程 reservation 和 emptyDir 物理 cap；但 orphan spool restart 清理、unlink 物理占用报告和 stalled-client progress deadline 仍需后续硬化。
- reassembly budget 是逻辑记账，不等于 RSS；Server limits 默认 1Gi 与 acceptance 的 2GiB gate 是不同概念，不可混用。

# 9. 错误分类、状态映射、重试与运行手册

## 9.1 gRPC/Agent 错误分类

| 场景 | 状态/结果 | 下一步 |
| --- | --- | --- |
| mode/filter/rate/snapLen 非法 | InvalidArgument，引擎不启动 | 修正 Policy；显式 ebpf 不得带 libpcap-only。 |
| start deadline nil/非法/过远 | InvalidArgument | 检查 Server/Agent 时钟和真实版本。 |
| deadline 已过期 | DeadlineExceeded | 同步时钟，调查排队/延迟；不会创建 tombstone。 |
| hostNetwork | 模式选择拒绝；Session Failed | 改用非 hostNetwork 目标，不授权整节点采集。 |
| stale/equal generation | FailedPrecondition | 由 Controller 推进代次，勿重用 Session UUID。 |
| tombstone 容量满的新 ID | ResourceExhausted | 等 replay shield 到期，调查异常 Session 创建速率。 |
| GetInfo provider 失败 | Unavailable | 查 Agent 主机工具/proc/BTF 和日志。 |
| 初始 eBPF capability 失败 | auto 可无事件回退；显式 ebpf Internal | 查 BTF、capabilities、seccomp、TC/接口。 |
| eBPF late runtime/detach | Internal，无同代回退 | 查 sticky Manager 错误、TC filters，必要时受控替换 Agent。 |
| libpcap 定位/启动/BPF 失败 | 可已发早 Info，随后 Internal | 查 netns、接口、tcpdump stderr 和权限。 |
| tcpdump 自主正常退出 | `unexpected tcpdump exit` | 查 target netns 消失、进程/节点事件。 |
| Stop 不存在/未来/stale | FailedPrecondition | 不分配历史；Controller 仍做本地清理。 |
| transport discarded | 原状态码 + unknown 文本 | 保留 transportLossUnknown，按缺口处理。 |
| canonical controlled stop | Canceled/DeadlineExceeded 精确 context 文本 | 仅在无 unknown/cleanup/Stop 错误时视为已核算。 |

## 9.2 HTTP 状态映射

| 状态 | 通用含义 |
| --- | --- |
| 400 | namespace/时间/cursor/参数非法，严格 JSON 失败，K8s Invalid/BadRequest。 |
| 401 | 缺 session、session 无效/过期；普通 Login 失败统一 401，包括 TokenReview API 错误、未认证和空 username。 |
| 403 | SAR 拒绝、Origin/CSRF 失败。 |
| 404 | Policy/packet/export metadata 不存在；WebSocket session membership 不匹配；未知路由也可能是标准 404。 |
| 405 | ServeMux 方法不匹配，不保证统一 JSON。 |
| 409 | Policy AlreadyExists/Conflict；export 全缺 raw 或 mixed link types。 |
| 413 | PCAP 单文件 spool 超限。 |
| 429 | 登录、session/CSRF 容量或 export 资源饱和；按 Retry-After。 |
| 500 | raw detail 非 not-found 错误、export spool/内部一致性错误。 |
| 503 | Authenticator 或 Authorizer 未配置、SAR API 错误、K8s/ClickHouse/Store 失败、普通 export snapshot 失败；TokenReview API/认证失败不走此行，而是统一登录 401。 |

普通 Store 查询不泄露 SQL/后端内部错误。K8s Policy 其他错误为 503；Session condition 比 API 瞬时状态更适合诊断异步 capture。

## 9.3 Retry/backoff 汇总

| 路径 | 当前策略 |
| --- | --- |
| 外层 Reconcile 的 NoRunningContainer/AgentUnavailable/PolicyDeleted | Pending + `RequeueAfter=2s`；PolicyDeleted 先停止 active run。 |
| runCapture 的同类条件 | 使用 sleepReconnect 的 jittered exponential delay；PolicyDeleted 为 Pending，无容器/无 Agent 按 reconnect 为 Pending 或 Degraded，后续 ToCaptureRequest no-container 为 Pending但仍走 reconnect sleep。 |
| Agent reconnect | min250ms/max5s，base 指数，实际 `[base/2,base]` jitter；同 run 不重置 attempt。 |
| ClickHouse 每表写 | 首次+4 retry，25/50/100/200ms，仅白名单暂时错误。 |
| Web browser live | 100ms 指数至 2s，可取消；每次非首次 open full-Session reconciliation。 |
| TLS Ensure | 每小时一次，单次 10s；Secret resourceVersion conflict retry。 |
| HTTP gap recovery | 不自动按固定 timer 无限重试；失败保留 Retry recovery，成功需耗尽 cursor。 |
| PCAP 饱和 | 不排队等待；429，Retry-After 1s。 |
| 正常 Pod 删除 | Completed，不作为故障反复重试。 |

## 9.4 常见故障运行手册

### 没有 Session 或没有包

1. `kubectl -n <ns> describe capturepolicy <name>` 查 Conflict；只有最老策略抓包。
2. `kubectl -n <ns> get capturesessions -o yaml` 查 Ready reason、Pod identity、agentName 和 generation。
3. 确认 Pod 已调度、非 hostNetwork、有 Running 普通容器和完整 ContainerID。
4. 确认目标节点 Agent Running/Ready，且实际流量经过 Pod、过滤/限速允许。
5. raw TTL 过期时 metadata 仍存在，不要把无 rawBase64 误判为无包。

### eBPF 失败或意外回退

1. 查 `status.captureMode/fallbackReason`；显式 ebpf 不应回退。
2. 查 `/sys/kernel/btf/vmlinux`、真实架构 object、hostPID/hostNetwork、capabilities、节点 seccomp 文件。
3. 查目标完整容器 ID、cgroup 匹配、netns 和宿主 veth；不同 Session 不能共享 eBPF host ifindex。
4. late detach/ring/clock 错误不会因 auto 回退；收集 Agent 日志和 `tc filter show`，不要先删任意 qdisc。
5. fallback 只说明该 Pod 当前使用 libpcap，不是内核矩阵 PASS。

### Agent 替换后未恢复

1. 查同节点 Ready Agent、固定 URI mTLS Secret 和版本 major。
2. 查 generation 是否推进、旧 run 是否完成、是否 `AgentIncompatible`。
3. 检查新 Agent 是否只清理精确 kubecap stale filters，及是否有 sticky terminal。
4. 恢复后检查 transportLossUnknown；无 backfill 是预期，不要求 counters 回到零。

### ClickHouse 不可用

1. `/readyz` 应 503；查 DSN/credentials/network/native port 和数据库日志。
2. 查 `kubecap_clickhouse_write_attempts_total{result=failure}`、Session Written/Dropped 和 ingest queue；声明的 batch-size/write-latency histograms 当前没有生产观测，不可用于判断实际批量或写延迟。
3. 恢复后等待 readiness、新批 Written 增长和 API 可见；确认 outage 期间新增 drops。
4. 注意三表可能部分写入，不要用 raw/message 单表行数判断整批原子性。
5. demo 可查 StatefulSet/PVC；生产外部数据库由管理员处理容量和认证。

### Ingress、cookie、Origin 或 port-forward 失败

1. 使用精确配置 HTTPS host，确认 ingress TLS Secret 和 NetworkPolicy selector/CIDR。
2. 确认 ALLOWED_ORIGINS 含 scheme+实际端口、SECURE_COOKIES=true；Server 不读 forwarded proto。
3. 登录必须带浏览器 Origin；CLI direct URL 不含 base path，私有 CA 用 `--certificate-authority`。
4. `kubecap web`/`kubectl cap web` 只监听 127.0.0.1；本机防火墙/VPN 仍可能拦截。
5. 代理后登录限流按 RemoteAddr 可能共享，需从拓扑解释 429。

### PCAP 被拒绝或警告

1. 确认 viewpayload、storeRaw 在流量发生前已开启、显式 from/to 非空。
2. 404 是无 metadata；409 可能是全缺 raw 或 mixed link types；后者指定 generation。
3. 429 是并发/aggregate 饱和，413 是单文件超限；按 Retry-After/缩小范围。
4. 查看 `Kubecap-Missing-Packets` 和 `Kubecap-Truncated`；文件体没有附加 summary。
5. 用 `tcpdump -nn -r <file>` 验证；不能据此宣称 Wireshark 已验证。

### TLS 续期/rotation 停住

1. 查 Secret data/annotations 的 phase/fingerprints，不输出私钥。
2. 确认两端所有目标 active Pods 存在、Running+Ready 且 annotation 匹配当前阶段。
3. trust 阶段未全 Ready 不签新 leaves；leaves 未全 Ready 不移除旧 CA。
4. 查 Server refresh 日志和 Role 的 secrets/deployments/daemonsets 权限；下小时或重启会恢复状态机。

# 10. 验证策略、实测证据与需求追踪

## 10.1 当前 CI 的实际证据

`.github/workflows/ci.yml` 在 PR、push master 和 workflow_dispatch 触发，contents read，按 workflow+PR/ref concurrency 取消旧运行。GitHub Actions [run 46926038596](https://github.com/kubenetworks/kubecap/actions/runs/46926038596) 在 SHA `3d9b72efbed8ff47ac3083ba70bb202941e4ba82` **SUCCESS**，关联 [PR #2](https://github.com/kubenetworks/kubecap/pull/2)，以下四个 job 均成功：

| Job | 执行内容 | 明确不覆盖 |
| --- | --- | --- |
| Go unit and race tests（20min） | Ubuntu 24.04；`go test ./... -count=1`、`go test -race ./... -count=1 -timeout=15m`、`go vet ./...`。 | 默认无 integration/e2e tags；三个 privileged eBPF 入口无 `KUBECAP_EBPF_TEST=1` 时 Skip。 |
| ClickHouse integration（25min） | Docker 检查；`go test -tags=integration ./... -count=1 -timeout=20m`。 | 真 ClickHouse 容器，不运行 e2e tag 或内核矩阵。 |
| Web unit, build, browser（20min） | Node24、npm ci、Vitest、TypeScript/Vite build、`git diff --exit-code -- web/dist`、Chromium、2 个 Playwright specs；诊断保留 7 天。 | 不执行 `npm run test:api`，不是 Kind 浏览器测试。 |
| Three-node Kind e2e（50min） | Kind v0.30.0、Helm v3.18.4、tcpdump、Docker，默认 `bash tests/e2e/run.sh`。 | 不设 `KUBECAP_E2E_PERFORMANCE=1`，故无 30min acceptance/90s overload；不做 Wireshark/kernel matrix。 |

Kind artifacts 仅收集日志、txt/json/resources，显式排除 kubeconfig、PEM、token、PCAP，保留 7 天并总是删 CI Kind。CI 四 job 成功取代研究笔记中“只有工作流定义、无运行结果”的旧状态，但不扩大任何未执行覆盖。

## 10.2 单元、race、vet 与静态覆盖

测试入口和精确场景以各 `*_test.go` 为准，本规格只归纳覆盖：

| 区域 | 覆盖重点 | 源码 |
| --- | --- | --- |
| API/controller | defaults、不可变 workloadRef、owner/oldest conflict、接管、未调度/无容器、generation 持久化、pre-Info Stop、未知损失、真实 mTLS/version。 | `api/kubecap/v1alpha1`、`internal/controller` |
| Capture/Agent | 模式矩阵、checked fractional rate、Composite 前置回退、target ID/cgroup/netns、libpcap helper、RPC Info/framing/status/coordinator/tombstone/drain。 | `internal/capture`、`internal/agent` |
| eBPF | Linux fake ring、替换/回滚/sticky terminal、TC priority/stale cleanup、config ABI/clock；特权 veth 另有独立环境门。 | `internal/agent/ebpf` |
| Ingest/protocol | queue/drop守恒、final flush、publish-after-write、flow identity、乱序/重传/FIN/RST、共享预算、HTTP/DNS 关联、畸形与超限。 | `internal/ingest`、`internal/protocol` |
| Store | retry 分类、TTL DDL、参数化过滤、canonical tie-break、raw/export 输入；真实行为见第 10.3 节。 | `internal/storage/clickhouse` |
| Auth/API/export | Token/session bounds、SAR cache/fail closed、redaction、Origin/CSRF、查询约束、live gap、PCAP spool/commit/abort。 | `internal/auth`、`internal/serverapi` |
| TLS/observability/CLI | 固定 URI、续期/rotation/resume、metrics/audit 无敏感 labels、CLI token/namespace/CA/uninstall 选择。 | `internal/platformtls`、`internal/observability`、`internal/cli` |

`make test` 是普通 Go tests，`make test-integration` 加 integration tag，`make helm-test` 为 lint+render，`make build-images` 注入同版本，`make e2e` 调默认 harness。没有 Web/performance 专用 Make target。

## 10.3 真实 ClickHouse 25.8 integration：9 个场景

唯一直接带 `integration` build tag 的测试文件是 `internal/storage/clickhouse/integration_test.go`；不存在 `tests/integration/` 目录。每场景启动 `clickhouse/clickhouse-server:25.8` testcontainer，等待 native 9000 和 HTTP 8123 `/ping`，startup 120s，测试自行 Terminate。当前 CI integration job 已成功执行该包。

1. **BatchRoundTripAndCoverage**：重复 WriteBatch 后 canonical query 只有一条，key/raw 精确 round trip，accepted packet/raw metrics 各记录两次实际接受。
2. **ProtocolMessageBatch**：HTTP/DNS 双向消息、request association、123456789ns/42ms latency、packetSequences、重复写和 wrong-namespace 隔离。
3. **ProtocolMessageCanonicalOrderBreaksEveryColumnTie**：STOP MERGES 下对每个非 key 列构造逆序版本，验证确定性 canonical winner。
4. **ProtocolMessageFiltersSelectVersionsBeforeCanonicalRanking**：protocol/time/namespace 过滤先于 ranking。
5. **PacketFiltersAndCursor**：Session/generation/workload/pod/protocol/IP/port/time、两页 cursor、源/目的方向和 namespace SQL 注入字符串无结果。
6. **PacketSummaryFilterPrecedesCanonicalLimitAndCursor**：summary 大小写包含先于 limit/cursor。
7. **CanonicalDedupAcrossPartitionsAndPages**：跨日重复 key、分页、coverage、raw stream、ReadRawPacket 选同一版本。
8. **ExportCoverageAndRawStream**：单/全 generation total/missing/truncated/link types/time bounds、单查询 optional raw、UTC、wrong namespace、callback error、missing/orphan raw。
9. **MigrateTTLAndOrderKeys**：三表引擎、eventDate partition、order keys、时间列 TTL，以及 168h/24h 改为 72h/3h 后仍正确。

`internal/agent/ebpf/capture_integration_test.go` 名字虽含 integration，实际 tag 是 `linux`，三个真实入口另需 `KUBECAP_EBPF_TEST=1` 和特权 Linux；不能把它算进上述九个 ClickHouse 场景。

## 10.4 Web、Playwright 与可选 RED fixture

Vitest include 为 `src/**/*.test.{ts,tsx}`；最终记录为 7 个文件、67 个展开场景，当前 CI Web job 成功。覆盖登录不保留 token、resource/auth/namespace epochs、policy forms、2s polling、live merge/pause/filter、generation-aware gap/cursor recovery、5000-row bound、详情乱序/raw 权限、messages、export missing/truncated/失效、虚拟表、协议树和 hex。

Playwright 为 Chromium headless、单 worker、45s/test；Go `web/e2e/testserver` 使用真实 production Router 和嵌入 UI，但 K8s/Store/Hub 是确定性 fake。两条流程：

1. Token 登录 -> namespace/Session -> 创建 policy -> live -> packet/detail/offset/hex -> pause/resume -> 无 `ranges` 的 legacy gap HTTP recovery -> 指定文件名 PCAP 下载并检查 microsecond magic `d4 c3 b2 a1` -> SPA fallback。
2. viewtraffic-only 用户详情看到 viewpayload 要求，导出被拒绝。

Vitest 的 compacted ranges 使用小写合成 fixture，Playwright 的 legacy gap 没有 `Ranges`；两者都不覆盖真实 Server 大写 `GapRange` JSON 到浏览器的单代或多代恢复。当前缺陷见第 11.2 节。

**可选脚本未通过**：`web/src/api.test.mjs` 的两个 Node tests 不在 Vitest/CI include；`npm --prefix web run test:api` 是 RED fixture，第 37 行把返回的 PCAPExport object 当 Blob 调 `arrayBuffer()`，正确对象字段是 `.blob`。这是测试维护项，不是当前 PCAP 产品回归证据；不得把 67/67 或 2/2 扩展成“所有 Web 脚本通过”。

## 10.5 三节点 Kind functional/security

最终保存的手工环境为三节点 Kind（1 control-plane+2 workers）、kindnet、ingress-nginx v1.12.1、ClickHouse 25.8、host-architecture images、static-Go no-shell workloads；最终 functional/security 记录 PASS 269.186s。当前 CI 的 Kind job 也在 `3d9b72efbed8ff47ac3083ba70bb202941e4ba82` 成功执行默认 functional/security。

主要覆盖：

1. rollout 新 UID/新 Session，旧新 HTTP 均可见，新 Session 为 eBPF。
2. 显式 eBPF 的 HTTP、DNS、TCP、UDP。
3. StatefulSet 强制 libpcap TCP。
4. 无效 BPF object 下 auto 真回退 libpcap且有 fallbackReason。
5. 显式 ebpf+bpfFilter 为 400；hostNetwork 为 Failed/HostNetworkUnsupported。
6. storeRaw=false 保留 metadata/detail 无 raw，export 409。
7. 同 Session eBPF->libpcap 新 generation，跨 link types export 409，单代 200/PCAP。
8. RBAC：capture-only 不能读、viewtraffic 可读不能 export/mutate、viewpayload 可 export、CLI apply/list。
9. HTTPS Sessions+Secure cookies，kubecap/kubectl-cap 两个 localhost forwarding。
10. Agent 删除/替换后 generation 推进、TCP 恢复、TC direct-action 数量不增。
11. ClickHouse outage 有新 drops，恢复后 Written 增长且 API 可见；最终该次 outage delta=2969、post-recovery Written delta=7690、visible=10、generation=10。
12. tcpdump 真读导出 PCAP，link type LINUX_SLL 且输出 IP。
13. 辅助 gates 覆盖 Session 稳定、独立计数、queue occupancy、live window、smoke/acceptance 输出隔离和 kernel-matrix 测试选择防空跑。

60 秒同 clock-domain probe 的最终记录为：2 Sessions、11424 samples、60.000924279s、kind-linux-vm，p95=504.951125ms、min=19.022708ms、max=543.951042ms、mean=1066 bytes，futureDated/gaps/readErrors 全 0。它不是 30 分钟 acceptance 的替代品。

## 10.6 Performance acceptance 门槛与最终实测

只有 `KUBECAP_E2E_PERFORMANCE=1` 才运行。资格要求为 10 Sessions、warmup>=2min、测量恰为 30min、aggregate target=5000 captured pps、约 1KiB UDP；override 参数即使断言通过也只生成 smoke/NOT VERIFIED。

所有 WebSocket 在共享 start 前连接，recorder 与 capture 位于 Kind Linux VM 共时钟；quiesce/settled 使 live 与 persisted delta 同区间，warmup/start/end 要求 SessionID、Running phase、generation 稳定。门槛包括：offered/captured pps target ±20%、mean 900..1200 bytes、实际 collection 覆盖全窗且每 Session 有 live window、p95<=2s、future-dated/read errors/gaps=0、live samples=persisted delta、Server max RSS<=2GiB且 post-warmup 非单调、internal queue drops=0且已知、全部 drop 精确对账、queue occupancy 不超真实容量、API/UI/独立 Agent/ingest/ClickHouse 计数一致。准确计数的非 queue kernel/reader loss 不额外要求 total=0。

最终独立运行环境：三节点 Kind、arm64、Linux `6.8.0-117-generic`、kindnet、BTF available、ClickHouse 25.8。无 duration/rate/assertion override，总退出 0，总耗时 2041.572s；Acceptance 1941.92s、Overload 99.21s。

| Acceptance 项 | 最终实测 |
| --- | ---: |
| 资格/结果 | `acceptanceEligible=true`、`acceptancePass=true`、PASS、errors=[] |
| 测量/warmup | 30m0.000961817s / 2m |
| target/offered/captured/persisted pps | 5000 / 4950.7417990513195 / 4950.7417990513195 / 4950.7417990513195 |
| livePackets / ClickHouseAcceptedDelta | 8,911,340 / 8,911,340 |
| mean packet bytes | 1066 |
| live p95 / min / max | 511.616751ms / 15.351292ms / 722.7945ms |
| live gap events / total WebSocket gaps / read errors / future dated | 0 / 0 / 0 / 0 |
| max Server RSS / post-warmup monotonic | 160,579,584 bytes / false |
| samples | memory/metric/session 各 61 |
| total drops / internal queue drops | 0 / 0，且 known=true |
| 最大观测 queue depth | 全局 16；每 Session capacity=10000 |
| ClickHouse calls/attempts/failures/retries | 69,952 / 69,952 / 0 / 0 |
| 对账 | API drops、UI counters、独立 counter deltas 全匹配；10 Session 全覆盖 |

## 10.7 Overload 门槛与最终实测

资格要求 2 Sessions、默认 requested 90s、target 50000pps；分正常、ClickHouse outage、恢复三段。恢复后每 Session Written 必须增长且 query-visible，不能用 generation 变化冒充 retry。门槛要求实际 drops、outage 新 drop/write failures、独立/API/UI 对账、max RSS<=2GiB且非单调、offered ±20%、captured>0且不高于 offered 101%、真实 queue 有界、write attempts>calls 证明 retry。wrapper 最终 PASS 还要求 acceptancePass、overloadEligible、overloadPass 同时为 true。

| Overload 项 | 最终实测 |
| --- | ---: |
| 资格/结果 | `overloadEligible=true`、`overloadPass=true`、PASS、errors=[] |
| requested duration/target | 1m30s / 50,000pps |
| activeTraffic 合计 duration | 49.121659334s；不是 requested/wall time |
| offered/captured/persisted pps | 46,560.82532653639 / 46,526.176659877405 / 45,928.334477871285 |
| total drops | 31,069 = Agent queue 1,702 + ingest queue 260 + ingest write 29,107 |
| 其他 drops | Agent other/rate/ring_buffer、ingest abandoned 均 0 |
| outage drop delta | 29,367 |
| ClickHouseAcceptedDelta | 2,256,076 |
| write calls/attempts/failures/retries | 1,022 / 1,030 / 10 / 8；outage 新 failures=10 |
| max Server RSS / monotonic | 272,343,040 bytes / false |
| 两 Session 最大 queue depth | 1,762 / 1,850；capacity 各 10000 |
| 恢复/对账 | 各查询到 10 包；API/UI/独立 counters 匹配；samples 各 9 |

**Overload 没有 live recorder**。JSON 的 livePackets=0、liveP95Latency 空、live gaps/read errors 零值不是 live-overload 证明；live 结论只能引用 acceptance/probe。

## 10.8 需求到测试/CI 追踪矩阵

| 需求 | 主要验证 | 当前证据 |
| --- | --- | --- |
| R-01 安装/CLI/卸载 | CLI unit、Helm lint/render、Kind Helm/forwarding | CI 成功；真实 uninstall NOT VERIFIED。 |
| R-02 登录/session | Auth/API unit、Vitest、Playwright、HTTPS Kind | 四 CI job 成功；token 提前吊销语义仍是限制。 |
| R-03 Policy 管理 | policy validation/API/CLI unit、Playwright/Kind | CI 成功；UI 编辑/删除不存在。 |
| R-04 冲突/接管 | Policy/Session lifecycle unit、rollout | CI 成功。 |
| R-05 身份/代次/无双流 | Controller/coordinator/真实 mTLS unit、rollout/Agent restart Kind | CI 成功；干净 EOF unknown 语义见限制。 |
| R-06 双引擎/过滤/限速 | capture/libpcap/eBPF unit、Kind eBPF/libpcap/fallback | CI 成功；完整内核矩阵 NOT VERIFIED。 |
| R-07 ingestion/损失 | ingester unit/race、ClickHouse outage Kind、overload | CI+最终 overload 成功。 |
| R-08 存储/查询 | Store unit、9 个真 ClickHouse scenarios | 当前 integration CI 成功。 |
| R-09 live/gap | Hub/API unit、Vitest、Playwright、Kind probe/acceptance | CI+最终 acceptance 成功，但 acceptance 的 gap 数为 0；小写前端 fixture、顶层 Server 单测和无 ranges 的 Playwright legacy gap 不证明真实单代/多代 GapRange wire-to-recovery。该路径有第 11.2 节正确性缺口；overload 无 live。 |
| R-10 分析/导出 | decoder/reassembly/API/export unit、Vitest/Playwright、tcpdump Kind | CI 成功；Wireshark NOT VERIFIED。 |
| R-11 授权/脱敏 | Auth/redaction/API unit、Playwright、两 RBAC 用户 Kind | CI 成功。 |
| R-12 TLS/rotation | platformtls unit/mixed handshake、HTTPS Kind | CI 成功；真实 CA 滚动 NOT VERIFIED。 |
| R-13 运维信号 | 已接线 metrics、audit、readiness unit 和 Kind outage/recovery | CI 成功只覆盖当前执行路径；active-captures、Agent reconnect/fallback、tcpdump exits 和两个 ClickHouse 观测 histogram 未接线，admin 暴露与 audit 范围另见限制。 |
| R-14 性能/过载 | opt-in performance harness | 最终独立运行 PASS；当前 CI 不运行。 |

## 10.9 NOT VERIFIED 与证据边界

- Linux 5.8/5.15/6.1/6.6 × amd64/arm64 共八行全部 **NOT VERIFIED / NOT EXECUTED**。arm64 Linux 6.8 Kind 结果不能填入这些行。
- Wireshark GUI/CLI **NOT VERIFIED**；当前只实际用 tcpdump 读取 PCAP。“用于 Wireshark”是格式/使用目标，不是实测声明。
- 真实集群 uninstall **NOT VERIFIED**；只有代码/单测覆盖选择性 CRD/PVC 语义。
- 真实集群 CA 滚动、其他 CNI/Ingress、privileged amd64、其他 kernels 和未执行 build/platform 组合均不能推断通过。
- 产品最终 READY 属于 `7a69170`；`3d9b72efbed8ff47ac3083ba70bb202941e4ba82` 的四 job CI SUCCESS 是新增证据，但不是新的全量产品审查，也不构成完整 A completion。该 CI SHA 的后续差异是文档和一个测试等待条件，产品行为基线仍为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`。
- 完整子项目 A completion evidence 仍 **NOT VERIFIED**，因为历史完成标准包含真实 kernel matrix 和 Wireshark。

# 11. 已知实现限制、偏差与后续修正

本章是当前状态的一部分，不是规范性目标。**正确性缺口**表示可能给出错误结果或错误状态，需要后续代码修正与回归测试；**语义差异**表示不同观测点/格式的可解释差异，本身不是独立缺陷；**当前限制**表示能力或运维保证较弱；**测试维护**不影响对应产品路径，但不能宣称通过。

## 11.1 与历史设计的冲突解决

| 主题 | 当前源码决议 |
| --- | --- |
| Session lastStatsTime | 当前类型/CRD 不存在，本文不保留旧设计字段。 |
| PCAP preflight | 当前生产不做独立 ExportCoverage preflight，而是单个 StreamExport 快照+temporary spool，同迭代计算 coverage。 |
| 断连 gap | Hub Gap 只表示 subscriber queue overflow；Agent reconnect 通过 Degraded、generation 和 unknown 表示，不由 Hub 自动发 Gap。 |
| eBPF 时钟 | 当前每次包分发成对读 mono/realtime，不是只在启动时计算固定 offset。 |
| libpcap readiness | 当前 Info 在 tcpdump ready 前，不能按旧理想流程写成 attach 后 Running。 |
| 性能数值 | 采用第 10 章最终 8,911,340 等结果，旧修复报告中的较早数值不再使用。 |
| CI 状态 | 当前 run 46926038596 已在 `3d9b72efbed8ff47ac3083ba70bb202941e4ba82` 四 job SUCCESS，关联 PR #2，取代“工作流未运行”的旧研究结论。 |

## 11.2 正确性缺口与所需后续修正

| 项 | 当前实际行为与影响 | 分类/后续要求 |
| --- | --- | --- |
| eBPF CIDR family | config 只保存 prefix bits/address bytes，没有 address family；C 比较只用当前包 family 限制最大 bits。`/0` 可跨 IPv4/IPv6 匹配，短 IPv6/IPv4 prefix 也可能按同字节跨族误匹配。 | **正确性缺口**。后续必须在 ABI/C 比较中保留并校验 family，并增加 `/0`、跨族同字节回归；当前不能声称 CIDR 只匹配原族。 |
| UI Session detail guard | Session 下拉切换不递增 detailRequest；旧 Session pending detail 在新 Session 下可能重新 setSelected。namespace/logout 有防护，但此序列缺测试。 | **正确性缺口**。后续需把 Session identity 纳入失效条件并添加切换回归。 |
| GapRange JSON casing（[第 20 卷 COR-06](./technical-spec/20-limitations-and-roadmap.md#202-必须后续修正正确性与合同)） | Server 的嵌套 range 实际为 `Generation/FromSequence/ThroughSequence`，浏览器读取小写 `generation/fromSequence/throughSequence`；非空 `ranges` 禁止顶层回退，真实单代和多代 Hub Gap 可错误恢复为零匹配却报告完成。acceptance 零 gap，小写前端 fixture、顶层 Server 测试和 legacy Playwright gap 均不证明真实 wire 路径。 | **正确性缺口**。为 GapRange 增加明确小写 JSON tags 或统一 wire DTO，并添加真实 Server JSON→浏览器的单代、多代 recovery 回归；不得把目标小写合同写成当前行为。 |
| start deadline | 只在 coordinator 入口检查；合法 pending 等前任超过 deadline 后仍可激活。 | **语义/合同偏差**。当前只保证 admission deadline；若要求 activation hard deadline，后续必须修改 pending context 和测试。 |
| 非受控 clean EOF | Info 后 engine nil->EOF 时，Controller 无 terminal error，只 AgentStreamEnded/无 backfill reconnect，不因 EOF 本身 latch unknown。生产引擎通常不主动 nil 结束，但协议层路径存在。 | **正确性边界**。不能宣称所有非受控结束都 unknown；后续需明确是否把意外 EOF 纳入 unknown，并测试。 |
| 可选 Node API fixture | `api.test.mjs` 对 PCAPExport object 调 arrayBuffer，保持 RED；CI 不包含。 | **测试维护**。修 fixture 为 `.blob` 后单独执行；不是产品 export 缺陷。 |
| 细分 drop metric label | Controller 传 rate_packet/rate_byte，allowlist 不含，二者折叠为 `packets_dropped_total{reason="other"}`。 | **可观测性偏差**。若需细分，后续需同步 allowlist/测试；当前不可按不存在 label 查询。 |

## 11.3 采集与协议的当前限制/语义差异

| 项 | 当前限制或差异 | 性质 |
| --- | --- | --- |
| GetInfo 静态能力 | EBPF 只等于 BTF 文件存在，不验证 memlock/verifier/ring/TC/权限；libpcap 只查三个二进制。显式 ebpf 可在 Info 后失败，libpcap 也可启动失败。 | 当前限制，不是端到端能力证明。 |
| libpcap 早 Info/linkType=0 | FindPID/cmd.Start/global header 前发 Info，hostInterface 只是请求值；真实包才有 link type。 | 当前语义，Running 不是 tcpdump readiness。 |
| 跨引擎 Stats | libpcap Received 是全部解码包；eBPF Received 是内核过滤/限速并成功读取且 UUID/gen 匹配的包。RingBufferDropped 在 libpcap 复用为 tcpdump kernel drops。Sent 都不是远端确认。 | **语义差异**；不能用同一公式推全网卡丢包。 |
| 跨引擎 filter parity | libpcap 将 CIDR 原文交 tcpdump；eBPF 规范化并做简化字节解析。eBPF 不解 VLAN、IPv4 分片、IPv6 扩展头；启用结构化过滤时这些包可能不匹配。raw BPF 只能 libpcap。 | 当前限制；除 CIDR family 外是解析覆盖差异，不是任意 cBPF 兼容承诺。 |
| target 多 PID | FindPID 返回第一个完整 ID 匹配 PID，不报歧义，扫描无 context；只支持指定 qualified 64-hex 和已知 systemd 前缀。 | 当前限制；未覆盖 runtime/cgroup 变体不能推断支持。 |
| TC 外部竞争 | attachMu 只串行 KubeCAP；外部抢 priority 的 FilterAdd 冲突不自动重试。stale cleanup 只认精确 kubecap 名，旧名称不删除。 | 当前限制，避免误删外部 TC。 |
| 重组 lazy expiry | 2 分钟 expiry 只在入口调用触发，无后台 sweeper；完全无新调用靠最终 Close。 | 当前限制，不代表到期时刻立即释放。 |
| 逻辑内存预算 | 512MiB 是保留字节 ledger，不含所有 Go heap/RSS；应用 disable 不影响基础包。 | 语义差异/容量边界。 |
| final flush 等待 | FinalFlushTimeout 限制写 context，但最后 `<-pumpDone` 无独立 timeout；自定义 CancelCapture 不关 input 可超过预算。生产依赖 Agent channels 正常关闭。 | 当前限制，生产有界关闭依赖该前提。 |
| 协议范围 | 只有基础协议与 HTTP/1.x/DNS；HTTP Upgrade/CONNECT 后 opaque，不能分析 tunnel 内容。packetSequences 是关联数据而非 Wireshark 级全协议导航。 | 当前范围，不是协议完成矩阵。 |
| 已分诊的 parser/test 小项 | 尚保留 direct mode-boundary/cgroup-v1 fixtures、TCP single-bit/zero cases、correlation-slot clearing、strict chunk framing policy、零计数 DNS STATUS/NXRRSET labels、normalized-sequence GoDoc、Published counter 文案和废弃兼容字段清理；这些是非阻断后续项，不应写成已完成。 | 后续维护/覆盖项； allocation/copy/ticker 与 JSON round-trip 优化只能在 benchmark 支持下进行。 |

## 11.4 CRD、存储与一致性的当前限制

| 项 | 当前限制 | 性质 |
| --- | --- | --- |
| CRD direct-write 校验 | 直接 K8s 写可绕过 Server 的 CIDR、协议、端口关系、BPF/mode、snapLen MaxUint32 校验，延后到 Session InvalidConfiguration。 | 当前限制；生产操作 SHOULD 走 Server API，后续可加强 CEL/webhook，但当前不存在 webhook。 |
| CaptureSession spec | 无 CRD CEL immutability；UID/node 靠 reconciler，policyRef 有意可变。 | 当前实现约束。 |
| WorkloadMismatch | terminal recognizer 列出该 reason，但当前无产生分支，也没有独立持续检查 Pod owner 是否仍匹配 Policy workload。 | 当前限制，不能宣称该 condition 已覆盖。 |
| Session GC | 新 Session 无 Policy ownerReference且已有 refs 被清空；删除 Policy/Pod 不靠 GC 删 CR。 | 当前语义，防止接管/GC 竞争；历史对象需另行管理。 |
| 三表非原子 | packets->raw->messages 无事务；部分行可存在而整批仍计 write loss。 | 架构限制，通过稳定 key+canonical read 缓解，不是强事务。 |
| Migration | 只有 CREATE IF NOT EXISTS 和 MODIFY TTL；无 schema version、ADD/MODIFY COLUMN、ORDER BY/engine/partition 自动迁移。 | 当前升级限制，旧 schema 需显式迁移。 |
| canonical raw 时间窗 | raw CTE 可从事先选 key 的时间窗外版本选 canonical raw，再由 selected_packets 控制可见性。 | 当前语义，重试去重需要，不应理解为事件时间被改写。 |
| ExportCoverage 差异 | 保留方法的 LinkTypes 来自 raw；生产 StreamExport 还检查 metadata。生产不调用独立 preflight。 | 语义差异，两方法不能互换宣称相同 preflight。 |
| nextCursor | 返回数等于 limit 就给 cursor，恰好末页也会多给一次空下一页。 | 无害语义差异，客户端必须容忍空页。 |
| raw/metadata retention | raw 默认 24h，metadata 7d；详情可存在但 raw 消失。 | 当前设计边界，不是丢失计数错误。 |

## 11.5 UI、导出与浏览器的当前限制

| 项 | 当前限制 | 性质 |
| --- | --- | --- |
| 普通查询单页 | packet snapshot 只有 200，messages 也只有 200；无普通上/下页，自动 cursor 仅用于 recovery。 | 当前功能限制，API cursor 存在不等于 UI 完整分页。 |
| message filters | UI messages 只传 session/generation/protocol/from/to，不继承 workload/pod/IP/port/q。 | 当前功能限制。 |
| recovery 时间无界 | 行/gap queue 有界，但从 epoch 到 now 全 cursor 扫描，无页数/请求数/deadline；range 在浏览器筛选。 | 当前资源限制，不能称 time-bounded recovery。 |
| packetSequences 展示 | 只显示文本，不可点击跳到关联包。 | 当前功能限制。 |
| 前端 auth 到期 | expires 不驱动前端定时登出，api client 不统一把 401 转登出；实际由 Server 拒绝。 | 当前 UX 限制。 |
| Policy UI | 只创建和数量提示，无列表详情、编辑或删除。 | 当前功能限制，CLI 提供完整策略操作。 |
| PCAP manifest | 没有 manifest endpoint/sidecar/trailer；只有两个 coverage headers 和纯 PCAP body。 | 当前合同，不应虚构 manifest。 |
| PCAP orphan spool | 进程/container restart 后同 Pod orphan reclaim、unlink 失败/物理占用报告仍需硬化；正常已获取 reservation 路径会 remove/release。 | **运维后续工作**。 |
| PCAP progress deadline | 没有 per-export write/progress deadline 专门处理 stalled client；复制失败会 abort，但等待进度可受 HTTP server 无整体 WriteTimeout 影响。 | **运维后续工作**。 |
| Export 文件系统 | 逻辑 aggregate 不含全部物理开销；专用 emptyDir 有 2GiB cap，但 ephemeral-storage requests 和 filesystem headroom 仍需部署者评估。 | 当前运维限制。 |

## 11.6 Auth、运维、Chart 与 CLI 的当前限制

| 项 | 当前限制 | 性质 |
| --- | --- | --- |
| bearer/session 生命周期 | TokenReview 仅登录时；短 token 过期/吊销后 opaque session 仍可到 8h。Server 重启立即全失效。 | 当前安全限制，需要更强约束时应缩短会话或另设身份过期来源。 |
| SAR/WS 复核 | allow/deny 缓存 30s；WebSocket 握手后不周期认证/SAR。 | 当前撤权窗口。 |
| 登录 peer | 只用 RemoteAddr，不信 forwarded IP；Ingress 后可能共享额度。 | 当前限流语义。 |
| 声明但未接线的指标 | `SetActiveCaptures`、`AgentReconnect`、`AgentFallback`、`TCPDumpExit` 和 `ObserveClickHouseBatch` 没有非测试调用；因此 active_captures、agent_reconnects、agent_fallback、tcpdump_exits、ClickHouse batch-size/write-latency 不反映生产事件。四个 vector 无预置 label，缺失不能读作零；单测手工调用只验证渲染/标签。 | **当前可观测性缺口**。不得将这些声明列入已验证运维信号；后续若接线需增加生产路径测试。 |
| admin metrics | 明文无认证，默认同 namespace Pod 可访问；无 metrics Service/Monitor。 | 当前暴露边界，需独立 scrape/网络设计。 |
| audit 范围 | 无成功 login/logout、普通读取、SAR 拒绝事件；login_failure identity/namespace 为空。 | 当前可见性限制。 |
| Server Pod 硬化 | 未显式 allowPrivilegeEscalation=false、readOnlyRootFilesystem、cap drop、seccomp。 | Chart 安全默认限制，不能宣称已具备这些字段。 |
| Agent Pod 硬化 | root+hostPID+hostNetwork，未 drop ALL；privileged 选项进一步扩大。Localhost seccomp 需逐节点预装，CNI 可忽略 hostNetwork policy。 | 当前高权限边界。 |
| demo ClickHouse | 单副本、无 resources/securityContext、unauthenticated default user，只靠 NetworkPolicy。 | 仅 demo，不是生产安全/HA 默认。 |
| 默认安装存储 | embedded=false 且 dsn 空，纯默认 values 不可运行 Server。 | 当前部署前置条件。 |
| image 一致性 | Server/Agent 独立 latest/tag 不保证同 release；只能运行时挡跨 major。 | 当前发布限制。 |
| release parser | 只做 major gate，不是完整 SemVer，不校验后续段或前导零归一化。 | 当前兼容语义。 |
| CLI direct TLS | 只有 `--certificate-authority` 用于 direct HTTPS；`--insecure-skip-tls-verify`、`--tls-server-name` 不复制。 | 当前 CLI 限制。 |
| CLI direct base path | 绝对 API path ResolveReference 丢弃 direct URL base path。 | 当前 CLI 限制。 |
| Port-forward 发现边界 | forward ready/close 各有 10s，但 Service/Pod 发现缺少覆盖整个 operation 的独立统一期限；不能据此声称所有发现路径都有同一个总 deadline。 | 非阻断运维后续项。 |
| CLI 双义 flags | policy 的 `--server` 与其他命令含义不同；公共 `--token` 不是 Server 登录 token。 | 当前接口语义，必须按第 2 章使用。 |
| 本地构建产物 | 本地已有 `bin/kubecap` 可能是旧 binary；版本/命令证据只来自当前源码构建。 | 验证卫生要求，不是当前源码功能。 |

# 12. 验收、完成定义、升级扩展、未来范围与参考

## 12.1 Acceptance 与 Definition of Done

子项目 A 的完整完成必须同时有真实执行证据，不以 READY 或单个 CI run 替代：

| 完成项 | 当前证据状态 |
| --- | --- |
| Helm/CLI 安装并连接 ClickHouse | Kind/Helm 和 CI 有证据；生产外部 CH 拓扑仍需部署验证。 |
| `kubecap web` 与 `kubectl cap web` loopback | Kind 两个 forwarding 子场景有证据。 |
| Token 登录并创建持续 Policy | API/Web/Kind 有证据。 |
| 默认 eBPF 与强制 libpcap 闭环 | 当前 Kind 环境有证据；声明内核矩阵未完成。 |
| live、协议树、hex、DNS/HTTP 关联、Session 状态 | Vitest/Playwright/Kind/性能 UI counters 有证据。 |
| rollout 新 Pod 自动抓取 | Kind 有证据。 |
| 单 Session PCAP 可由 Wireshark 打开，缺口/截断可见 | **NOT VERIFIED**：只由 tcpdump 实际读取；UI warning 已测。 |
| HTTPS Ingress 下 RBAC/namespace 隔离 | 当前 Kind 环境有证据。 |
| 无 viewpayload 不可 raw/export | API/Playwright/Kind 有证据。 |
| 自动化、构建矩阵、性能报告真实通过 | 指定四 CI job 和最终性能运行通过；kernel matrix、未执行平台组合仍 NOT VERIFIED。 |

因此当前结论是：**产品范围审查在 `7a69170` READY，指定 SHA 的 CI 成功，最终 acceptance/overload 实测成功；完整 A completion 仍 NOT VERIFIED。** 不得写成“所有支持/完成检查均通过”。

后续宣布完整完成时，还必须：

1. 在 `tests/e2e/kernel-matrix.md` 对应真实 kernel/arch/BTF 环境逐行执行并保存结果，禁止 `no tests to run` 空通过。
2. 用 Wireshark GUI 或 CLI 真实打开包含正常、截断和缺口说明语义的 PCAP，并记录版本/命令。
3. 对真实 upgrade/uninstall/PVC retention 和 CA rotation 做环境验证。
4. 修复或明确缩小第 11 章正确性缺口；每项修正必须有针对回归，不能以文档改名代替。GapRange 修正必须另有真实 Server JSON→浏览器的单代和多代 compacted-gap recovery 测试，不能由 legacy gap、合成 fixture 或零-gap acceptance 代替。
5. 保持普通/race/vet、9 个 ClickHouse 场景、Web build/unit/Playwright、Kind functional/security、默认 acceptance/overload 全部有对应源码 SHA 的成功证据。
6. 保持证据不含 token、kubeconfig、私钥、PCAP payload 等敏感 artifacts，并同步更新本 as-built 文档。

## 12.2 升级与扩展规则

1. **身份兼容**：新 Pod UID 必须新 Session UUID；同 Pod 仅通过更高 generation 重启；不得复用 UUID 或重置跨代计数。
2. **配置兼容**：ApplyDefaults 后才 hash/校验；新增字段必须定义默认、JSON/CRD schema、API strict decode、generation 行为和两种引擎语义。
3. **线上协议**：proto 字段编号不得重用；首 Info、包键、Stats 观测点、终止 unknown 和 Stop acknowledgment 不得被静默弱化。
4. **存储升级**：新列/键/TTL 不能只改 CREATE schema；必须提供显式 migration、重试幂等、canonical tie-break 和真 ClickHouse 测试。不得假定多表事务。
5. **API 兼容**：所有新流量路由必须定义认证、SAR、Origin/CSRF、namespace 下推、错误状态、body/limit 和 redaction；不能增加任意 SQL/BPF/shell 通道。
6. **UI/live**：历史/live/recovery 共用完整键；新事件必须有界、可失效、可重连 reconciliation；pause 不得暂停 Server 采集。
7. **部署安全**：Server 保持单副本直到独立 HA 设计；Agent 权限扩大、seccomp/NetworkPolicy 变化必须显式审查和真实节点验证。
8. **证据更新**：改变当前行为时同时更新本文、历史设计只作背景；测试未执行就写 NOT VERIFIED，不从单元测试推断集群/内核通过。

## 12.3 明确 out-of-scope 的未来项目

- B：OpenSSL/BoringSSL/Node TLS probes 与版本矩阵。
- C：Go crypto/tls、寄存器 ABI、stripped/inline/arch 适配。
- D：Java TLS 独立 PoC；没有稳定接口的构建明确不支持，不隐式注入 JVM Agent。
- HTTP/2、HPACK、gRPC、TLS 元数据增强、MySQL、PostgreSQL、Redis 和依赖图。
- 对象存储快照、跨集群/长期归档和新的数据库适配层。
- Server 多副本 HA、跨副本 browser session/live 广播、Controller leader/状态分片和分布式 exactly-once。
- 完整 Wireshark 显示过滤器、任意用户 BPF、hostNetwork 按 Pod 隔离、Windows Agent。

这些项目必须分别经历独立规格、计划、实现和验证；当前 A 的实现不得被解释为已经提供上述能力。

## 12.4 术语表

| 术语 | 定义 |
| --- | --- |
| CapturePolicy | 用户声明工作负载持续抓包意图的 namespaced CRD。 |
| CaptureSession | Controller 为一个 Pod UID 建立的采集生命周期对象。 |
| SessionID | Session 的 UUID；跨 generation 稳定，跨 Pod UID 不复用。 |
| generation | 同 Session 内一次采集流 incarnation 的单调编号。 |
| sequence | 某 Session/generation 内从 1 开始的包序号，允许因丢弃有洞。 |
| incarnation/run | 一个 generation 对应的 Agent stream、ingestion 和协议处理上下文。 |
| Info | Capture 流必须首发的引擎信息；eBPF 在 attach 后，libpcap 在 ready 前。 |
| Stats | Agent 观测点计数；Received/Sent 不是持久化确认。 |
| Ingester | Server 的有界 queue、decode、batch、ClickHouse write 和 publish 协调器。 |
| Persisted/Written | WriteBatch 整体成功的逻辑确认计数。 |
| Published | WriteBatch 成功后已调用 Hub.PublishBatch 的计数。 |
| transportLossUnknown | 末端 transport 是否无法判定的粘滞状态位，不是数值 drop。 |
| CO-RE | 利用 BTF 重定位的 eBPF 可移植加载方式。 |
| TC/clsact | 在宿主 Pod veth 双向挂载抓包程序的 Linux traffic control 入口。 |
| ring buffer | eBPF 到用户态的共享有界事件通道。 |
| libpcap | 本文回退路径，具体由 nsenter+tcpdump PCAP stdout 实现。 |
| netns | 目标容器的 Linux network namespace。 |
| FlowID | canonical transport/endpoints 的 FNV-64a 标识，用于应用消息关联。 |
| TCP reassembly | 对乱序/重传 TCP 字节重组并解析应用消息的 Session-local 状态。 |
| canonicalization | 查询时按业务键和全列确定性排序选唯一版本，不依赖 merge。 |
| Hub | 按 Session 向有界 WebSocket subscriber queues 发布持久化事件的组件。 |
| Gap | 慢 live subscriber 被压缩事件的 inclusive sequence envelope，不是网络缺口全知证明。 |
| reconciliation | 浏览器断连/gap 后用 HTTP 历史游标补回已持久化行的过程。 |
| raw | 原始抓包字节，独立 viewpayload 权限和 TTL。 |
| PCAP spool | 导出在提交 HTTP 成功前用于完整校验的临时文件。 |
| TokenReview | Server 用 Kubernetes API 验证 bearer token 的调用。 |
| SAR | SubjectAccessReview，Server 以用户身份对 namespace 资源/verb 做授权。 |
| SPIFFE URI | Server/Agent mTLS 的固定组件身份，不依赖动态 Pod IP。 |
| READY | 指定产品审查范围可合并，不等于全部支持/完成矩阵已验证。 |
| NOT VERIFIED | 没有对应执行证据，不能推断 PASS。 |

## 12.5 参考资料

### 当前仓库一手资料

- 历史设计（仅背景）：`docs/superpowers/specs/2026-11-30-ebpf-capture-platform-design.md`
- 当前实现研究：`.superpowers/spec-research/agent-capture.md`、`.superpowers/spec-research/controller-storage.md`、`.superpowers/spec-research/api-operations.md`、`.superpowers/spec-research/web-verification.md`。
- 最终产品审查：`.superpowers/sdd/final-current-review.md`
- 用户与运维入口：`README.md`
- 测试环境：`tests/e2e/README.md`、`tests/e2e/kernel-matrix.md`
- 公共契约：`api/kubecap/v1alpha1`、`api/agent/v1/agent.proto`、`internal/storage/clickhouse/schema.sql`
- CI：`.github/workflows/ci.yml`
- Chart 与安全 profile：`charts/kubecap`

### 外部执行证据

- 当前 GitHub Actions run（`3d9b72efbed8ff47ac3083ba70bb202941e4ba82`）：<https://github.com/kubenetworks/kubecap/actions/runs/46926038596>
- 当前关联 PR #2：<https://github.com/kubenetworks/kubecap/pull/2>
- 最终性能记录的本地证据目录为 `/tmp/kubecap-e2e-final-races-cache.SJZ52M/`；它是易失的本地保存证据，不是持久 artifact URL。本文只引用审查记录中的非敏感数值，不附带 token、kubeconfig、私钥或 PCAP。

### 架构对照

Kubeshark 仅作为早期能力/架构对照，不是当前实现依赖或验证证据：<https://github.com/kubeshark/kubeshark>。当前源码、测试和上述执行记录才是本规格的行为依据。
