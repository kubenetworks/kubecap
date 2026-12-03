---
title: CLI、构建与部署当前实现
date: 2026-12-03
status: 当前实现（as-built）
scope: kubecap/kubectl-cap、内嵌 Helm Chart、Server/Agent 配置、镜像身份与节点前置条件
source_baseline: f8d7130aa06992aaac88fc354b26e165d039bf8f
---

# 17. CLI 与部署

## 17.1 目的、范围、非目标与边界

本分册描述两个 CLI 入口、 Helm 生命周期、localhost port-forward、policy API 客户端、全部生产环境变量和 Chart values，以及部署安全边界。行为以当前源码为准；本地既有 `bin/kubecap` 不是证据。

非目标包括：CLI 任意 SQL/BPF/shell 通道、Agent 非 Linux 运行、Server 多副本 HA、自动生产 ClickHouse 管理、逐节点自动安装 seccomp、standalone Helm 之外的包管理器，以及 B/C/D TLS 能力。采集语义见[总规范](../technical-spec.md)，UI 见[Web 分册](16-web-analyzer.md)，故障处置见[运行手册](18-observability-and-runbook.md)。

| 模块 | 调用方 | 被调用方/依赖 |
| --- | --- | --- |
| `cmd/kubecap` | 管理员/操作者直接执行 | 共用 `internal/cli.NewRootCommand("kubecap")` |
| `cmd/kubectl-cap` | 安装为 `kubectl-cap` 后执行 `kubectl cap` | 同一 root，Use/错误前缀为 `kubectl-cap` |
| Helm 生命周期 | install/status/uninstall | Helm SDK、内嵌 Chart、Kubernetes REST config |
| Web/policy forward | web 和无 direct URL 的 policy | client-go SPDY、Service/Pod 发现、127.0.0.1 listener |
| Policy API | policy list/apply/delete | Server token login、cookie、Origin、CSRF |
| Server/Agent | Chart/Kubernetes | Go 1.24 静态二进制、mTLS、ClickHouse、Linux 主机能力 |

## 17.2 入口、信号与认证插件

两个入口均建立 SIGINT/SIGTERM `signal.NotifyContext`，用该 context 执行 Cobra；错误打印到 stderr 并 exit 1。root 设置 `SilenceUsage=true`、`SilenceErrors=true`。Cobra 另外提供内建 `help` 和 `completion` 命令。

两个入口都 blank-import `k8s.io/client-go/plugin/pkg/client/auth`。当前 client-go v0.34.1 聚合包注册 legacy `oidc`、`azure`、`gcp`；标准 kubeconfig/exec 等仍由 client-go 处理。两个入口各有 `TestLegacyOIDCAuthProviderIsRegistered` 防止聚合插件被误删。KubeCAP policy 登录不直接使用这些插件结果，而要求显式 token 来源，见 17.5。

## 17.3 全部公共 flags 与双义参数

公共持久 flags：

| 类别 | 当前 flags |
| --- | --- |
| KubeCAP | `--release=kubecap`、`--platform-namespace=kubecap-system`、`-n/--namespace=kubecap-system` |
| kubeconfig 选择 | `--kubeconfig`、`--context`、`--cluster`、`--user` |
| 身份模拟 | `--as`、`--as-uid`、`--as-group` |
| client cache/请求 | `--cache-dir`、`--disable-compression`、`--request-timeout` |
| Kubernetes TLS | `--certificate-authority`、`--client-certificate`、`--client-key`、`--insecure-skip-tls-verify`、`--tls-server-name` |
| Kubernetes endpoint/token | `-s/--server`、`--token` |

`--server` 和 token 有两套容易混淆的意义：

| 位置 | `--server` | token 来源/意义 |
| --- | --- | --- |
| install/status/web/uninstall | Kubernetes API server | 公共 `--token` 是 Kubernetes client-go bearer token。 |
| `policy` 子树 | **KubeCAP Server URL**；空则临时 port-forward | 登录 token 只来自 `--token-file` 或 `KUBECAP_TOKEN`，文件优先且 trim；公共 `--token` 不自动成为 KubeCAP 登录 token。 |

policy 下 `--server` shadow 了同名 Kubernetes flag，但 Kubernetes kubeconfig/CA 仍用于需要 port-forward 的发现与 SPDY。direct Server URL 只允许 http/https、有 host、无 userinfo；绝对 API path 会丢弃 direct URL 的 base path。

## 17.4 全部业务命令与输出

| 命令 | 私有 flags | 实际行为与成功输出 |
| --- | --- | --- |
| `install` | `--set` 可重复、`--wait=true`、`--timeout=5m` | 解析重复 set、打印警告、加载内嵌 Chart；Helm Get 成功则 Upgrade，只有 `driver.ErrReleaseNotFound` 进入 Install+CreateNamespace；其他 inspection 错误直接失败。输出 release 名称、状态、namespace。无 CLI `-f/--values`。 |
| `status` | 无；拒绝位置参数 | Helm Status；输出 NAME/NAMESPACE/STATUS/REVISION/CHART。 |
| `web` | `--port=0`；拒绝位置参数 | 建 loopback forward，打印 `KubeCAP web UI: http://127.0.0.1:<port>`，启动平台浏览器 opener，等待 context 或 forward 结束。 |
| `policy list` | 继承 `--token-file/--server`；拒绝位置参数 | 登录后 GET policies；要求 200，以两个空格缩进原 JSON。 |
| `policy apply` | `-f/--filename` 必需；拒绝位置参数 | 严格 YAML/JSON；先 POST，任何 409 再 PUT 同名；只接受 201/200，输出 `CapturePolicy ns/name applied`。 |
| `policy delete NAME` | 恰好一个 NAME | DELETE 后要求 204，输出 `CapturePolicy ns/name deleted`。 |
| `uninstall` | `--yes=false`、`--timeout=5m`；拒绝位置参数 | 未 `--yes` 直接失败；Helm Uninstall Wait=true 成功后才删两个 KubeCAP CRD。 |

`policy apply` 文件必须具有 `apiVersion=kubecap.io/v1alpha1`、`kind=CapturePolicy`、metadata.name 和最终 metadata.namespace。使用 strict YAML 转换/解码，只发送 metadata 与 spec。spec 可表达 workloadRef、captureMode、interface、结构化 protocols/CIDR/ports、bpfFilter、snapLen、storeRaw、maxPacketsPerSecond/maxBytesPerSecond；Server 是最终校验和默认化权威。

CLI 不负责验证目标 workload 已存在。Server 的 create/update/delete 成功才产生 audit；apply 对 409 的无条件 PUT 不是 Kubernetes SSA，也没有 resourceVersion 乐观并发参数由 CLI 自行管理。

## 17.5 Platform namespace 与 target namespace

| 命令族 | platform namespace | target namespace |
| --- | --- | --- |
| install/status/web/uninstall | 显式 `--platform-namespace` 优先；未显式时，历史 `--namespace` 作为 platform alias；否则 `kubecap-system` | 不适用 |
| policy forward | 始终 `--platform-namespace` | `-n/--namespace` 始终是目标 CapturePolicy namespace |
| policy apply | 同上 | 只有显式 `-n` 才覆盖/核对文件；未传则用文件 namespace |
| policy list/delete | 同上 | 未传 `-n` 时继承公共默认 `kubecap-system`，目标分离时必须显式指定 |

这一区分避免把 port-forward 建到业务 namespace，但 list/delete 的共享默认值仍是易误用点。web 使用解析后的 platform alias；policy 不使用该 alias 规则来决定目标。

## 17.6 Port-forward 算法、并发与清理 owner

`startServerPortForward` 的实际流程：

1. 从公共 ConfigFlags 构造 REST config 和 Kubernetes client。
2. 在指定 platform namespace 读取 `<release>-server` Service；无 port 报错。
3. 按 Service selector list Pods，选择第一个 Running、未删除且 Ready=True 的 Pod。
4. remote port 取第一个 Service port 的 targetPort；named port 的 `IntValue()==0` 时回退 Service `port`。
5. 对该 Pod 的 `pods/{name}/portforward` 建 SPDY dialer。
6. `NewOnAddresses` 只绑定 `127.0.0.1`，映射 `<local>:<remote>`；local 0 自动分配。
7. 启动 `ForwardPorts` goroutine，记录 mutex 保护的 runErr 并关闭 done；另一个 goroutine 在 context 结束时 Close。
8. 等待 Ready、done、10 秒 startup timeout 或 context；成功后 URL 取 `GetPorts()` 第一个 local port。

`localForward.Close` 用 `sync.Once` 关 stop，并最多等 done 10 秒；重复 Close 不会再次 close channel。web 的 defer 拥有最终 Close；policy 在操作结束同样 defer Close。startup/close 各有 10 秒界限，但 Service/Pod discovery 没有覆盖整个 operation 的独立统一 deadline，只能依赖传入 context 和 client 配置。

`openBrowser`：Darwin 用 `open`，Windows 用 `rundll32 url.dll,FileProtocolHandler`，其他 OS 用 `xdg-open`。只等待进程成功 Start，后台 Wait；web 随后等待的是 forward/context，不是浏览器进程退出。

## 17.7 Policy HTTP 客户端、cookie、CA 与 logout

每个 policy 操作只登录一次：创建 cookie jar，POST token，要求 200 和非空 csrfToken；operation 复用 session，结束时用独立 10 秒 context best-effort logout，忽略 logout 结果。HTTP client 总 timeout 10 秒，响应读取上限 2 MiB，超限报错。已知 token 在返回错误中替换为 `[REDACTED]`。

非 GET 请求自动设置实际 `Origin=<scheme>://<host>`；登录之外的所有非 GET 带 `X-CSRF-Token`。body 非 nil 时设置 JSON Content-Type。状态错误优先解析 Server `error.message`，否则只含 HTTP status。

CA 行为：

- `--certificate-authority` 同时进入 Kubernetes config 和 direct KubeCAP HTTPS roots；文件加入 system pool，自定义 transport TLS≥1.2。
- `--insecure-skip-tls-verify` 与 `--tls-server-name` 不复制到 direct policy transport。
- direct URL 的 userinfo 被拒绝；不能用 URL 携带登录 token 代替 TokenReview。

**Secure loopback 兼容**：当 base 是 HTTP 且 hostname 是数值 loopback，而 Server 因 `SECURE_COOKIES=true` 返回 Secure 的 `kubecap_session/kubecap_csrf` 时，Go cookie jar 不会经 HTTP 正常回送。CLI 保存这两个响应 cookie，并在 jar 尚未提供同名 cookie时手工补发。这不是对非 loopback HTTP 的普遍 Secure 绕过。

## 17.8 Install/upgrade/uninstall 状态机

```text
install
  -> parse --set -> 对显式 agent.privileged / embedded demo 打警告
  -> Helm Get
       成功       -> Upgrade(Wait,Timeout) -> deployed 或错误
       NotFound   -> Install(CreateNamespace,Wait,Timeout) -> deployed 或错误
       其他错误   -> 终止，不落入 Install

uninstall --yes
  -> Helm Uninstall(Wait=true,Timeout)
       失败 -> 不删 CRD
       成功 -> 删除 capturepolicies.kubecap.io、capturesessions.kubecap.io
                NotFound 视为已删；其他错误返回“release 已卸载但清理失败”
  -> 保留 ClickHouse 数据、StatefulSet PVC 和 namespace
```

owner 是调用 CLI 的管理员；Helm 负责 release 资源，CLI 只额外负责两个 CRD。standalone `helm uninstall` 不执行该额外 CRD 删除，遵循 Helm `crds/` retention。真实集群 uninstall 和 PVC 保留仍 NOT VERIFIED，单测只证明调用顺序与选择性。

## 17.9 Server 全部生产环境配置

Server 唯一 flag 为 `--listen=:8080`，应用是明文 HTTP；KUBECAP_VERSION 不是运行时配置。环境变量如下：

| 环境变量 | 默认/必填 | 当前语义 |
| --- | --- | --- |
| `POD_NAMESPACE` | **必填** | TLS Secret、默认 Agent namespace；空即启动失败。 |
| `POD_IP` | **实际必填** | admin bind IP；必须有效 IP。 |
| `POD_NAME` | Chart 注入 | 当前 Server 源码未读取。 |
| `TLS_SECRET` | `kubecap-mtls` | 平台 CA/leaf 共用 Secret。 |
| `SERVER_NAME` / `AGENT_NAME` | `kubecap-server` / `kubecap-agent` | rollout Deployment/DaemonSet 与 Ready gate 名称。 |
| `TLS_DIR` | `/etc/kubecap/tls` | 读取 ca.crt/client.crt/client.key。 |
| `AGENT_NAMESPACE` | `POD_NAMESPACE` | Session controller 查询 Agent 的 namespace。 |
| `AGENT_PORT` | `9443` | 正整数，Agent client 再限制 1..65535。 |
| `ALLOWED_ORIGINS` | 空 | 逗号分隔、trim；空时仍可同源 Origin。 |
| `SECURE_COOKIES` | `false` | Go ParseBool；TLS terminating proxy 路径应 true。 |
| `ADMIN_PORT` | `9090` | 正整数；内部 AdminAddress 对非法值回退 9090。 |
| `LOGIN_PER_PEER_PER_MINUTE` | `10` | 正整数固定窗口额度。 |
| `LOGIN_GLOBAL_PER_MINUTE` | `100` | 正整数固定窗口额度。 |
| `INGEST_QUEUE_SIZE` | `10000` | 正整数，每 Session queue packets。 |
| `CLICKHOUSE_BATCH_SIZE` | `5000` | 正整数 packets。 |
| `CLICKHOUSE_BATCH_INTERVAL` | `500ms` | 入口只要求 ParseDuration；非正值最终由 Ingester 回默认。 |
| `LIVE_QUEUE_SIZE` | `256` | 正整数，每 WebSocket client events。 |
| `EXPORT_CONCURRENCY` | `2` | 正整数进程级并发。 |
| `EXPORT_SPOOL_LIMIT` | `1Gi` | Kubernetes quantity，正的整字节。 |
| `EXPORT_TOTAL_SPOOL_LIMIT` | `2Gi` | 正整字节且不得小于 per-file。 |
| `EXPORT_TEMP_DIR` | 空（OS temp） | trim；Chart 设置专用目录。 |
| `CLICKHOUSE_DSN` | 与 ADDRESS 二选一 | url.Parse 后要求 scheme=tcp、Host 非空；可含 `/database` 和 userinfo；代码不显式要求 port。 |
| `CLICKHOUSE_ADDRESS` | 无 | DSN 为空时使用；两者皆空失败。 |
| `CLICKHOUSE_DATABASE` | `kubecap` | DSN path 非空时覆盖。 |
| `CLICKHOUSE_USERNAME` / `CLICKHOUSE_PASSWORD` | 空 | 非空 env 优先 DSN userinfo。 |
| `CLICKHOUSE_METADATA_TTL` | `168h` | ParseDuration；Migrate 要求正且整小时。 |
| `CLICKHOUSE_RAW_TTL` | `24h` | 同上；raw 可先于 metadata 过期。 |

启动先 `Ensure` TLS（10s），最多 10s 等证书挂载，再打开 ClickHouse 并用 30s migration context；之后建 manager、Ingester、Agent client、应用/admin listener。应用 ReadHeaderTimeout=5s、IdleTimeout=90s，无整体 Read/WriteTimeout；admin ReadHeaderTimeout=5s。共享 10s shutdown 先并行关两个 HTTP server，再等 workers，最后 Close Store。

## 17.10 Agent 全部生产环境配置

Agent Linux-only，唯一 flag `--listen=:9443`，mTLS gRPC 最低 TLS 1.2。

| 环境变量 | 默认 | 当前语义 |
| --- | --- | --- |
| `TLS_DIR` | `/etc/kubecap/tls` | 读取 `ca.crt,tls.crt,tls.key`。 |
| `PROC_ROOT` | `/proc` | target locator proc root；Chart 未显式设置。 |
| `NODE_NAME` | 空 | HostInfo 节点名，Chart 从 `spec.nodeName` 注入。 |

不支持 env 覆盖 listen、BTF 路径、工具路径或链接版本。`CLICKHOUSE_SKIP_USER_SETUP=1` 和 `CLICKHOUSE_DB` 只属于 demo ClickHouse 容器，不是 Agent/Server 配置。Agent 进程 GracefulStop 和共享 eBPF Close 共用一个 10 秒总预算；libpcap 依赖 stream 取消、stdout close 和子进程 Wait。

## 17.11 Helm values 全量与默认值

Chart version/appVersion 均 `0.1.0`，CLI embed 与 standalone Helm 使用同一目录。

| value | 默认/约束 |
| --- | --- |
| `server.replicas` | 1；其他值 Chart fail，实际策略 Recreate。 |
| `server.image.repository/tag/pullPolicy` | `ghcr.io/kubenetworks/kubecap-server` / `latest` / `IfNotPresent` |
| `server.service.port` / `server.adminPort` | 8080 / 9090 |
| `server.loginPerPeerPerMinute` / `loginGlobalPerMinute` | 10 / 100 |
| `server.resources.requests` | cpu 100m、memory 128Mi |
| `server.resources.limits` | cpu 1、memory 1Gi |
| `server.ingest.queueSize/batchSize/batchInterval/liveQueueSize` | 10000 / 5000 / 500ms / 256 |
| `server.exports.concurrency/spoolLimit/totalSpoolLimit/tempDir` | 2 / 1Gi / 2Gi / `/var/tmp/kubecap/exports` |
| `agent.image.repository/tag/pullPolicy` | `ghcr.io/kubenetworks/kubecap-agent` / `latest` / `IfNotPresent` |
| `agent.port` / `privileged` / `hostPID` | 9443 / false / true |
| `agent.capabilities` | SYS_ADMIN,SYS_PTRACE,NET_RAW,NET_ADMIN,BPF,PERFMON,SYS_RESOURCE,IPC_LOCK |
| `agent.seccompProfile.type/localhostProfile` | Localhost / `kubecap/kubecap-agent.json` |
| `agent.resources.requests` | cpu 50m、memory 64Mi |
| `agent.resources.limits` | cpu 500m、memory 256Mi |
| `clickhouse.embedded.enabled/storage/image` | false / 20Gi / `clickhouse/clickhouse-server:25.8` |
| `clickhouse.dsn/credentialsSecret/database` | 空 / 空 / kubecap |
| `clickhouse.metadataTTL/rawTTL` | 168h / 24h |
| `ingress.enabled/tls/className/host` | false / true / 空 / 空 |
| `ingress.annotations/tlsSecret` | `{}` / `kubecap-ingress-tls` |
| `networkPolicy.enabled` | true |
| `networkPolicy.ingressNamespaceSelector` | `kubernetes.io/metadata.name=ingress-nginx` |
| `networkPolicy.ingressPodSelector` | `app.kubernetes.io/name=ingress-nginx` |
| `networkPolicy.allowCIDRs` | `[]` |

credentialsSecret 必须提供 `username`、`password` keys。启用 Ingress 时 tls 必须为 true、host 必填，Chart 自动把 ALLOWED_ORIGINS 设为 `https://<host>`、SECURE_COOKIES=true；非标准外部端口需像 e2e 一样显式修正 origin。启用 Ingress 且 ingress selectors/CIDR 全空时 NetworkPolicy Chart fail。

**纯默认 values 不可运行 Server**：embedded=false 且 dsn 为空。必须设置 external `clickhouse.dsn`，或仅评估环境启用 `clickhouse.embedded.enabled=true`。embedded 模式会覆盖 Server DSN 为内部 native 9000/database。

## 17.12 Chart 资源、RBAC 与 NetworkPolicy

固定资源：两个 namespaced CRD（CapturePolicy/kcap、CaptureSession/kcs）、Server ServiceAccount、TLS Role/RoleBinding、Server ClusterRole/ClusterRoleBinding、空 Opaque mTLS Secret、Server Deployment+Service、Agent DaemonSet、默认 Server/Agent NetworkPolicies。可选资源为 TLS Ingress、embedded ClickHouse headless Service+单副本 StatefulSet+PVC+NetworkPolicy。没有 Agent Service、admin metrics Service、ServiceMonitor/PodMonitor。

平台 RBAC（不是用户 SAR）：

| 范围 | 权限 |
| --- | --- |
| namespace Role | core secrets get/create/update；apps deployments/daemonsets get/update/patch；core pods get/list。Secret rule 无 resourceNames。 |
| ClusterRole 认证 | tokenreviews create、subjectaccessreviews create。 |
| ClusterRole 目标 | pods get/list/watch；deployments/statefulsets/replicasets get/list/watch。 |
| ClusterRole KubeCAP | capturepolicies/capturesessions get/list/watch/create/update/patch/delete；两者 /status get/update/patch。 |

Server NetworkPolicy 同时选择 Ingress/Egress：Web 默认允许同一 peer 上 namespace label 与 ingress-nginx Pod label 均匹配，可改 selectors/增加 CIDR；admin 允许同 namespace 任意 Pod。Egress 规则彼此为 OR：同 namespace 任意 Pod（未限 port）、任意目的地 Agent TCP port、DNS UDP/TCP 53、任意目的地 TCP 443/6443、ClickHouse TCP port。DSN host 末尾端口用于 ClickHouse 规则，默认 9000；这不是严格 apiserver/ClickHouse IP allowlist。

Agent policy 只限制 Ingress 为同 namespace、当前 release Server labels 到 Agent port。Agent 是 hostNetwork，部分 CNI 不执行该 policy，因此 mTLS 必须保留。embedded ClickHouse 只允许同 namespace 当前 release Server 到 9000。Chart 没有全 namespace default-deny。

## 17.13 Pod 安全与 seccomp 前置条件

Server Pod 设置 runAsNonRoot、UID/GID/fsGroup=65532、fsGroupChangePolicy=OnRootMismatch；TLS 只读挂载，export emptyDir 可写且 sizeLimit=totalSpoolLimit。TLS Secret volume `optional:true` 是为了让启动进程先创建 Secret 再等待挂载，不表示无证书可运行。

Agent 设置 root、hostNetwork=true、hostPID 默认 true、Linux nodeSelector、容忍全部 taints、`automountServiceAccountToken=false`，不挂 host `/`。默认 privileged=false，显式 add 上表 capabilities，未 drop ALL；mTLS volume 非 optional，只投影三项。Agent probes 只是 gRPC TCP socket，不代表一次 GetInfo/Capture 成功。

**逐节点 MUST 前置条件**：把 `charts/kubecap/files/kubecap-agent-seccomp.json` 安装到每个合格节点的 `/var/lib/kubelet/seccomp/kubecap/kubecap-agent.json`。Chart/CLI 不写节点文件；Kind harness 会自动做这一步。profile 默认 SCMP_ACT_ERRNO/errno 1，基于 Moby v27.5.1 allowlist/archMap；setns 由 SYS_ADMIN gate，ptrace/process_vm 由 SYS_PTRACE gate，bpf 由 BPF gate，perf_event_open 由 PERFMON gate。它不是内核兼容证明。

已知硬化缺口：Server 未显式 `allowPrivilegeEscalation=false`、readOnlyRootFilesystem、cap drop 或 seccompProfile；Agent root+hostPID+hostNetwork 且未 drop ALL；`agent.privileged=true` 显著扩大权限。demo ClickHouse 无 resources/securityContext，使用 unauthenticated default user，依赖 NetworkPolicy，只适合评估。

## 17.14 构建、镜像与 release 身份

`go.mod` 声明 Go 1.24.0、toolchain go1.24.7。Make targets：普通 `test`、`test-integration`、两个静态 `build-cli`、带版本 `build-images`、`generate-bpf`、`helm-test`、默认 `e2e`。没有 Web/performance 专用 Make target。

| 镜像 | 构建与运行 |
| --- | --- |
| Server | golang:1.24-bookworm build，CGO=0，可 TARGETOS/TARGETARCH；distroless static nonroot，USER 65532，暴露 8080/9090。 |
| Agent | CGO=0、GOOS=linux；Debian bookworm-slim，安装 CA/tcpdump/util-linux/iproute2，打包 amd64/arm64 BPF objects，暴露 9443。 |

两个 Dockerfile 都要求非空 build arg `KUBECAP_VERSION`，通过 `-ldflags -X internal/buildinfo.Version` 注入。普通 Go 变量默认 `dev`；`LinkedVersion()` 不读环境。`make build-images` 从 Chart appVersion 取同一值，`hack/release-version.sh` 拒绝空和 `dev`；e2e 可用 build-time KUBECAP_VERSION 覆盖并链接两端。

Capture 前 GetInfo 比较真实二进制版本：完全相同兼容，否则 trim/可选 v，要求含 `.` 且 major 全数字，同 major 兼容；跨 major 为 `AgentIncompatible`，不是 Helm install 失败。`dev` 只与精确 dev 兼容。这不是完整 SemVer，不校验 minor/patch 或归一化前导零。

默认 Server/Agent 使用独立 `latest` tag，无法保证同 release；运行时 gate 只挡跨 major。发布证据应固定 digest、真实链接版本和源码 SHA，而不是相信镜像名。

## 17.15 端到端安装到卸载示例

```text
管理员 -> 每个 Linux 节点: 安装 reviewed Localhost seccomp JSON
管理员 -> CLI: kubecap --kubeconfig K --platform-namespace kubecap-system \
             install --set clickhouse.dsn=tcp://clickhouse.database.svc:9000/kubecap
CLI -> Helm: Get；NotFound -> Install+CreateNamespace，Wait=true，Timeout=5m
Server -> Kubernetes: Ensure mTLS Secret；等待挂载
Server -> ClickHouse: Open + 30s 内 CREATE/ALTER TTL
Server -> admin: POD_IP:9090 /metrics；app: :8080
操作者 -> CLI: kubecap --platform-namespace kubecap-system -n shop \
             policy apply -f web.yaml --token-file /secure/token
CLI -> Kubernetes: 在 kubecap-system 找 Service/Ready Server Pod
CLI -> 127.0.0.1: SPDY forward -> Server token login -> POST policy
CLI -> Server: best-effort logout；CLI 本地 Close forward
分析者 -> CLI: kubecap --namespace kubecap-system web --port=0
CLI -> 浏览器: 打开 loopback URL，持续持有 forward 直到取消
管理员 -> CLI: kubecap uninstall --yes
CLI -> Helm: 等 release 删除成功 -> 仅删两个 KubeCAP CRD -> 保留 PVC/数据/namespace
```

纯默认安装会因无 ClickHouse 地址失败；体验环境可显式 `--set clickhouse.embedded.enabled=true`，但必须接受 demo 警告与 PVC 保留语义。

## 17.16 测试、CI 与 NOT VERIFIED

| 层级 | 证据 |
| --- | --- |
| CLI unit | `internal/cli/install_test.go`、`policy_test.go`：CRD 选择/顺序、确认、privileged warning、token 文件/env、platform/target、CSRF/Origin、Secure loopback、CA；两个入口 legacy OIDC 测试。 |
| Helm | `charts/charts_test.go`、`charts/kubecap/tests/render_test.sh`、Make `helm-test`：嵌入 helpers、单副本、镜像、资源、RBAC、NetworkPolicy、seccomp gate、Ingress 约束。 |
| 进程 | Server export env/shutdown/store-close 测试；Agent 总关闭期限测试；buildinfo 环境不可重标测试。 |
| CI | 当前 run [46926038596](https://github.com/kubenetworks/kubecap/actions/runs/46926038596) 在 `3d9b72e` SUCCESS，unit、integration、Web、Kind 四 job 全通过。 |
| Kind | functional/security 覆盖两个 CLI localhost forwarding、CLI apply/list、HTTPS、Helm/CLI installer 能力；详见[验证分册](19-verification-and-acceptance.md)。 |

真实集群 uninstall/PVC retention、真实 CA rotation、其他 CNI/Ingress、privileged amd64、其他内核和未执行 build/platform 组合均 NOT VERIFIED。Kind 的自动 seccomp 安装不能证明未准备生产节点受支持。

## 17.17 已知限制与源码索引

限制包括：direct TLS flags 不完全继承、direct base path 被丢弃、policy 双义 server/token、list/delete 默认目标 namespace 易误用、port-forward 发现无统一总期限、纯默认无存储、独立 latest/tag、major-only parser、Server/Agent 硬化缺口、demo 非生产、admin 无认证明文、CRD/PVC 卸载差异。后续边界见[限制与路线图](20-limitations-and-roadmap.md)。

一手源码：[root](../../internal/cli/root.go)、[install/uninstall](../../internal/cli/install.go)、[port-forward](../../internal/cli/web.go)、[policy client](../../internal/cli/policy.go)、[kubecap 入口](../../cmd/kubecap/main.go)、[kubectl-cap 入口](../../cmd/kubectl-cap/main.go)、[Server 入口](../../cmd/kubecap-server/main.go)、[Agent 入口](../../cmd/kubecap-agent/main.go)、[values](../../charts/kubecap/values.yaml)、[Server 模板](../../charts/kubecap/templates/server.yaml)、[Agent 模板](../../charts/kubecap/templates/agent.yaml)、[RBAC](../../charts/kubecap/templates/rbac.yaml)、[NetworkPolicy](../../charts/kubecap/templates/networkpolicy.yaml)、[seccomp profile](../../charts/kubecap/files/kubecap-agent-seccomp.json)、[Server Dockerfile](../../build/Dockerfile.server)、[Agent Dockerfile](../../build/Dockerfile.agent)、[Makefile](../../Makefile)。
