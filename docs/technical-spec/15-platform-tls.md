---
title: 平台 mTLS、证书续期与分阶段 CA 轮换
date: 2026-12-03
status: 当前实现（as-built）
scope: CA/leaf 密钥与固定身份、Secret schema、续期触发、stable/trust/leaves 持久状态机、Ready/fingerprint 门、冲突恢复和握手验证
---

# 15. 平台 mTLS、证书续期与分阶段 CA 轮换

## 15.1 目的、范围与边界

本卷描述 `internal/platformtls.Manager` 如何生成并持久化 Server/Agent 共享 CA 和两张 leaf，如何通过 Secret 与 Pod template annotations 驱动滚动，以及 Agent RPC 两端如何执行固定 URI 的 mTLS 验证。产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`，`3d9b72e` 仅调整测试等待条件。

用户 TokenReview/Cookie/SAR 不属于本卷，见[第 12 卷](./12-authentication-authorization.md)。应用 HTTP/Ingress 的外部 TLS 证书不是 platformtls 管理的 CA，HTTP 路由见[第 13 卷](./13-http-api.md)。PCAP 内容保护另见[第 14 卷](./14-pcap-export.md)。系统部署与 RBAC 总图见[总规范](../technical-spec.md#419-平台-tls-续期与-stabletrustleavesstable-rotation)。

非目标：cert-manager 集成、外部 HSM/KMS、每 Agent 独立身份、动态 Pod IP DNS SAN、在线热加载、跨集群 CA、Server 多副本轮换协调，以及宣称真实集群 CA rotation 已执行。当前固定身份是组件身份，不是终端用户授权。

## 15.2 组件、输入输出与调用关系

| 组件 | 输入 | 输出/调用 | 源码 |
| --- | --- | --- | --- |
| `platformtls.Manager` | Kubernetes client、namespace、Secret/Deployment/DaemonSet 名、可选 Now | Secret data/phase；Pod template rollout annotations；Ready gate | `internal/platformtls/manager.go` |
| Server 启动/后台循环 | `POD_NAMESPACE,TLS_SECRET,SERVER_NAME,AGENT_NAME,TLS_DIR` | 启动一次 Ensure；每小时一次；等待挂载后构造 Agent client | `cmd/kubecap-server/main.go` |
| Agent 启动 | `TLS_DIR` 下 ca/tls keypair | 读取一次并创建 mTLS gRPC server | `cmd/kubecap-agent/main.go` |
| Agent RPC server | CA、Agent server keypair | 要求并验证 Server client chain + URI | `internal/agent/rpc/server.go` |
| Controller Agent client | CA、Server client keypair、Agent PodIP/port | 手动 CA/ServerAuth chain + Agent URI 验证；不以 IP 为身份 | `internal/controller/agent_client.go` |
| Helm | release namespace/name、可配置名称 | 空 Opaque Secret、RBAC、Secret volumes、rollout 目标 | `charts/kubecap/templates/tls.yaml`、`server.yaml`、`agent.yaml`、`rbac.yaml` |

Manager 的公开输入字段为 `Client`、`Namespace`、`SecretName`、`ServerName`、`AgentName`、`Now`。Now 用于确定性测试，生产为 time.Now。`Ensure(ctx)` 是唯一调和入口；没有独立 rotation CRD 或数据库状态。

## 15.3 密钥、证书字段与固定身份

### 15.3.1 CA

| 字段 | 当前值 |
| --- | --- |
| 私钥 | 每次新 CA 使用 `ecdsa.GenerateKey(P-256, crypto/rand)` |
| 私钥编码 | SEC1 DER，PEM type `EC PRIVATE KEY` |
| 证书编码 | DER，PEM type `CERTIFICATE` |
| serial | crypto/rand 生成的 `[0,2^128)` 随机整数 |
| Subject CN | `KubeCAP platform CA` |
| NotBefore | `now-5min` |
| NotAfter | `now+10*365*24h`，不是按日历闰年计算的十年 |
| CA 约束 | `IsCA=true`、`BasicConstraintsValid=true` |
| KeyUsage | `CertSign | CRLSign | DigitalSignature` |
| 签发 | 自签，公钥来自新 ECDSA key |

### 15.3.2 两张 leaf

| 项 | Agent server leaf | Server client leaf |
| --- | --- | --- |
| Secret cert/key | `tls.crt` / `tls.key` | `client.crt` / `client.key` |
| CN | `kubecap-agent` | `kubecap-server` |
| 固定 URI SAN | `spiffe://kubecap/agent` | `spiffe://kubecap/server` |
| ExtKeyUsage | 仅 ServerAuth | 仅 ClientAuth |
| KeyUsage | DigitalSignature | DigitalSignature |
| 私钥 | 每张 leaf 独立 ECDSA P-256 | 每张 leaf 独立 ECDSA P-256 |
| NotBefore | `now-5min` | 同左 |
| NotAfter | `min(now+90d, CA.NotAfter)` | 同左 |
| BasicConstraints | Valid=true，IsCA=false | 同左 |
| serial | 独立随机 128-bit 范围整数 | 同左 |

签发生成的证书各有一个精确 URI SAN，不生成 DNSNames/IPAddresses。`VerifyURI` 对已有证书要求 URI SAN 数组中存在精确字符串；它允许外部证书还有其他 URI，但不接受相似 URI、CN 或 Pod IP 替代。

续期验证聚焦 keypair、URI、chain、有效期和 EKU；没有额外比较旧 leaf CN 或旧 key 算法。新签发证书始终使用上表算法和 CN。

## 15.4 Secret schema 与派生 annotations

### 15.4.1 数据和元数据

Helm 只声明空 `type: Opaque` Secret，不用 Helm certificate helper，因为需要固定 URI SAN。Manager 在同一个 namespaced Secret 中维护六个 data key：

| key | 内容 |
| --- | --- |
| `ca.crt` | stable 为单 CA PEM；trust/leaves 为旧 bundle 后追加新 CA 的多 CA PEM |
| `ca.key` | 当前用于签发的 CA 私钥；进入 trust 时替换为新 CA key |
| `tls.crt`,`tls.key` | Agent server leaf/keypair |
| `client.crt`,`client.key` | Server client leaf/keypair |

Secret annotation `kubecap.io/tls-phase` 持久化 `stable`、`trust` 或 `leaves`。Manager 使用完整 Secret 对象的 original snapshot 做 data/stringData/annotations 比较；无变化时不 Update。其他 labels/annotations 和未识别 data key 不在 reconcile 中主动清除。

**边界**：trust/cert fingerprint 不是必须写入 Secret 的字段。Manager 从当前 Secret data 派生下表，并写入 Deployment/DaemonSet 的 `spec.template.metadata.annotations`，Pod 再继承：

| Pod template annotation | 公式 |
| --- | --- |
| `kubecap.io/tls-phase` | 当前 Secret phase |
| `kubecap.io/tls-trust` | 小写 hex `SHA256(ca.crt 原始字节)` |
| `kubecap.io/tls-cert` | 小写 hex `SHA256(tls.crt || 0x00 || client.crt)` |

pair fingerprint 的零字节分隔避免简单拼接歧义。annotations 变化本身触发 workload rollout；没有额外手动重启命令。

### 15.4.2 Secret volume 与启动等待

Server Chart 的 Secret volume `optional:true`，因为启动进程先 Ensure 创建/更新 Secret，再等待挂载；启动等待只检查 `ca.crt,client.crt,client.key` 存在且非空，最多 10 秒，每 100ms 轮询。随后 `NewAgentClient` 才真正 LoadX509KeyPair/解析 CA，格式错误仍会使启动失败。

Agent Secret volume `optional:false`，只投影 `ca.crt,tls.crt,tls.key`，并在启动时一次读取。两端都没有 watch/hot reload；续期和 CA 状态必须经 Pod rollout 生效。

Server 的 namespaced TLS Role 允许 secrets get/create/update、deployments/daemonsets get/update/patch、pods get/list。Secret rule 没有 resourceNames，因此实际 RBAC 范围是该 namespace 的 Secrets，不只是 KubeCAP Secret；部署者必须将 Server SA 视为相应敏感权限主体。

## 15.5 续期触发与前置校验

### 15.5.1 调用频率和 deadline

生产启动在 10 秒 context 内调用一次 Ensure；成功并完成证书等待/存储/controller 初始化后，后台 ticker 每小时再调用，每次独立 10 秒 context。后台错误只记录 `platform certificate refresh failed`，等待下一轮，不直接退出进程；root context 取消后停止 ticker 循环。

90 天 leaf、30 天 renew window、10×365 天 CA 和一小时频率都是固定常量/循环值，不由 env 或 Helm value 配置。可配置的是 Secret、workload 名称和 TLS_DIR，而不是算法、URI 或生命周期。

### 15.5.2 每个 leaf 的续期条件

`leafNeedsRenewal` 对 Agent/Server 任一满足即令两张 leaf 一起重签：

1. cert 或 key 缺失；
2. `now+30d` 严格晚于 CA.NotAfter；
3. `tls.X509KeyPair` 失败或证书列表为空；
4. leaf PEM 无法解析、精确 URI 不符；
5. `now+30d` 严格晚于 leaf.NotAfter；
6. 以当前 CA 为 Roots、`CurrentTime=now`、要求的 ServerAuth/ClientAuth 做 `certificate.Verify` 失败。

恰好 `now+30d == NotAfter` 时 `After` 为 false，本轮不触发，下一次小时调用会越过边界。stable 下仅 leaf 续期保留 CA 和 ca.key；两张 leaf 总是同时更换，cert fingerprint 因而变化。

`issueLeaves` 顺序为 Agent 后 Server。如果第二张签发失败，第一张只修改了内存 Secret map，尚未 writeSecret；本次返回错误，不形成半张 leaf 的 Kubernetes 写入。

### 15.5.3 CA、bundle 和私钥异常

- `ca.crt` 为空：生成全新 CA 和两张 leaf，phase=stable，覆盖六个受管 key，并 roll 已存在 workloads。
- CA PEM 非法、证书解析失败、bundle 含非 CA：Ensure 返回错误，不自动删除证据或重建。
- ca.key 缺失/非 EC PEM/解析失败/与 bundle 任一 CA 公钥不匹配：只要旧 CA bundle 可解析，就保留旧 trust 并进入 staged rotation，而不是拒绝启动。
- `matchingCA` 从 bundle 末尾向前找与 EC 私钥公钥匹配的 CA；正常 trust bundle 最后一个就是新 CA。
- stable 单 CA 且 `now+30d > CA.NotAfter`：启动 CA rotation。
- trust/leaves 要求 bundle 至少两个 CA；stable 要求恰好一个，否则返回状态错误。

## 15.6 持久化 stable → trust → leaves → stable 状态机

### 15.6.1 总体原则和 legacy 恢复

每次 Ensure 从 API 重新 GET Secret，不依赖进程内 phase。注释“每次最多推进一个持久 rotation phase”意味着：启动 rotation 的调用只写 trust；trust 调用在 gate 后可写 leaves；leaves 调用在 gate 后可写 stable。续期/初始化是 stable 内证书更新，不是跳过 CA rotation 阶段。

`persistedPhase` 规则：

```text
annotation 明确为 trust/leaves -> 采用该 phase
否则 bundle 有多 CA:
    两张 leaf 都能由当前 CA 验签且 URI 正确 -> leaves（兼容旧版）
    否则 -> trust
否则 -> stable
```

因此旧版无显式 phase 的多 CA Secret 可恢复；单 CA 的非 trust/leaves annotation 会归一为 stable。legacy 推断本身只检查签名和 URI，进入 leaves 后还会执行完整续期验证。

### 15.6.2 状态与 owner 表

| 当前状态 | 本次 Ensure 的动作 | 推进/等待条件 | Owner |
| --- | --- | --- | --- |
| 无 CA | 生成 CA+两 leaf，stable；Create/Update Secret；roll Agent 再 Server | 不做 Ready gate；API/签发错误直接失败 | Manager |
| stable，CA 不临期，leaf 有效 | 保持 data；必要时补 stable annotation；同步 annotations | 幂等，无 Secret 变化则不 Update | Manager |
| stable，leaf 需续期 | 同 CA 签两张新 leaf，stable；写 Secret；roll 两端 | 不等 Ready，本轮结束；下轮仍可校验 | Manager |
| stable，CA 临期或 key 不可用 | 生成 new CA/key；`ca.crt=old bundle+new CA`；保留旧 leaves；phase=trust | 只进入 trust；写 Secret/roll 后结束 | Manager |
| trust | 重新编码完整 CA PEM，保持旧 leaves；同步 trust rollout；查 Ready/fingerprint gate | 未全 Ready：保持 trust，返回 nil；全 Ready：签 new-CA leaves，phase=leaves，写 Secret/roll | Manager + kubelet/Deployment/DaemonSet |
| leaves | 必要时按当前 CA 续签；同步 leaves rollout；查 Ready/fingerprint gate | 未全 Ready：保持 leaves，返回 nil；全 Ready：`ca.crt=current CA`，phase=stable，写 Secret/roll | Manager + kubelet/Deployment/DaemonSet |
| 非法 CA PEM/bundle，或 CA 数量与 phase 不匹配 | 返回错误，不写理想化成功状态 | 下小时或重启重试；非法 CA PEM 需人工修复 | Manager/运维 |

未知 phase annotation 本身不是错误：只有显式 `trust/leaves` 被直接采用；单 CA 的其他 annotation 归一为 `stable`，多 CA 则忽略未知 annotation 并按 leaf issuer 推断 `trust/leaves`。上表错误来自 malformed CA 数据或 phase/bundle 的 CA 数量不匹配，不来自未知 phase 字符串本身。

trust 中新 CA key 已写入，但新 leaf 必须等所有目标 active Pods 使用 old+new trust 后才签发。leaves 中 old/new leaf 混合可互认，因为所有已过 trust gate 的 Pod 都信任双 CA。只有所有 active Pods 已 Ready 且带 new-leaf fingerprints 后才移除旧 CA。

最终 stable 写/roll 后没有额外的“prune 后全 Ready”阶段；其安全性依赖此前 leaves gate。后续 Ensure 仍同步 stable annotations 并执行正常续期检查。

### 15.6.3 精确顺序图

```text
初始 stable: CA0 + leaves0
   |
   | CA0 进入 30 天窗口，或 CA0 key 丢失/不匹配
   v
Ensure A: trust = {ca.crt: CA0+CA1, ca.key:key1, leaves:leaves0}
          写 Secret -> roll Agent -> roll Server
   |
   | 后续 Ensure；所有 active Pods Running+Ready，phase/trust/cert 匹配
   v
Ensure B: leaves = {ca.crt: CA0+CA1, ca.key:key1, leaves:leaves1(CA1)}
          写 Secret -> roll Agent -> roll Server
   |
   | 后续 Ensure；所有 active Pods Running+Ready 且匹配 leaves1
   v
Ensure C: stable = {ca.crt: CA1, ca.key:key1, leaves:leaves1}
          写 Secret -> roll Agent -> roll Server
```

在 production 有 ServerName/AgentName 时，每次调用最多完成上述一个字母步骤；如果 Pod gate 未满足，状态可跨多小时/进程重启保持。focused unit tests 将两个 workload 名置空，此时 readyPodsUse 直接 true，故连续三次 Ensure 可依次经过三阶段；这不是生产绕过 gate 的配置建议。

## 15.7 Ready/fingerprint gate 的实际语义

Manager 依次检查 ServerName、AgentName；每个 workload 以精确 label selector 查询同 namespace Pods：

```text
app.kubernetes.io/name=<workload name>
```

对每个 workload：

1. List 失败返回错误；List 为空返回 not ready。
2. 删除中的 Pod 不计 active，也不因旧 phase 阻塞。
3. 至少一个 active Pod，否则 not ready。
4. 每个 active Pod 必须 `status.phase=Running` 且有 `PodReady=True` condition。
5. 每个 active Pod 的 annotations 必须逐项等于当前 phase、trust fingerprint、cert fingerprint。

任一 workload 不满足即停止后续检查并返回 `(false,nil)`；Ensure 保持 phase 并返回 nil，而不是把正常等待写成 refresh error。API error 则返回 error并由后台日志记录。

该 gate 不读取 Deployment observedGeneration、DaemonSet updatedNumberScheduled 或 rollout status，也不直接读取 Pod 已挂载 Secret bytes。它把“Running+Ready+继承自 template 的 fingerprint”当作 rollout 证据，依赖 Kubernetes Secret volume 正常传播。Chart 的名称/label 默认一致；自定义 SERVER_NAME/AGENT_NAME 时必须同时保持实际 workload 名称和 Pod label 一致，否则 gate 会找不到或等待错误对象。

## 15.8 Rollout、resourceVersion 与失败恢复

### 15.8.1 写和 rollout 顺序

`persistAndRoll` 先 `writeSecretIfChanged`，再 `syncWorkloads`；后者固定先 Agent DaemonSet Update，再 Server Deployment Update。Pod template annotation 不变时不 Update。RBAC 允许 patch，但当前代码实际用 GET + Update。

外层 Ensure 和每个 workload rollout 都使用 `retry.RetryOnConflict(retry.DefaultRetry)`。当前 client-go DefaultRetry 为 5 steps、10ms base duration、factor 1.0、jitter 0.1，并受 Ensure 的 10 秒 context 限制；非 Conflict 错误不在这个 helper 内重试。

### 15.8.2 Secret 并发与原始 resourceVersion

每次 conflict retry 都重新 GET Secret，original=DeepCopy。Update 使用最初 GET 对象保留的 resourceVersion，不做第二次 GET 把新 RV 偷拷到 stale data 上。发生冲突时，外层重试以新对象重新计算，因而保留并发 labels/metadata。

测试 `TestEnsureRenewalUsesOneGetAndOriginalResourceVersion` 验证无冲突更新一次 GET/一次原 RV Update；`TestEnsureConflictPreservesConcurrentMetadata` 验证冲突后 refetch 且不覆盖并发 label。

Create 路径在 GET NotFound 后 Create；若竞争者在二者之间创建导致 AlreadyExists，它不是 RetryOnConflict 的 Conflict 类别，本次 Ensure 会失败并等下一轮/启动错误，而不是在同一 helper 内自动转换 Update。

### 15.8.3 部分 rollout 与重启

- Secret 写成功、Agent rollout 失败：本次错误；下次从持久 Secret 派生 annotations 重试，无需重新签一套。
- Agent 成功、Server 失败：同样重试；Agent template 已匹配时不再 Update，Server 后补。
- trust/leaves 第一次 persist 成功而第二次 phase 写发生 conflict：外层重新 GET 当前 phase，重新等待 gate 后再推进，不能用过期 RV 覆盖并发状态。
- Server rollout 可能终止正在运行 Manager 的 Pod；重启后从 Secret phase/data 恢复并重新同步，而非依赖 invocation 内 CA 变量。
- 后台失败不 crash loop；启动 Ensure 失败则 Server 启动失败。
- Ready gate 的“未 ready”不是 error；没有 call 内 sleep/retry 等 Pod，下一轮小时 Ensure 才再检查。

## 15.9 mTLS 握手的实际验证算法

### 15.9.1 Agent 验证 Server client

Agent 默认 `:9443`，读取 `ca.crt,tls.crt,tls.key`，TLS 最低 1.2：

```text
ClientAuth = RequireAndVerifyClientCert
ClientCAs = ca.crt pool
普通 TLS 验证 client chain/ClientAuth
VerifyPeerCertificate:
  verifiedChains[0][0] 必须存在
  VerifyURI(leaf, "spiffe://kubecap/server")
```

无 client certificate、错误链、错误 EKU 或错误 URI 都使握手失败。成功只证明共享 Server 组件 credential，不证明某个终端用户获得某 namespace 授权。

### 15.9.2 Controller 验证 Agent server

Controller 连接动态 `AgentPodIP:port`，TLS>=1.2。代码设置 `InsecureSkipVerify=true` 是为禁用默认 DNS/IP hostname 语义，**不是跳过安全验证**；回调手动执行：

1. rawCertificates 非空并解析 leaf；后续证书解析为 intermediates。
2. `leaf.Verify` 使用配置 Roots、intermediates、`KeyUsages=[ServerAuth]`。
3. 至少一条 verified chain，对 verified leaf 要求精确 `spiffe://kubecap/agent`。

因此 Pod IP 不进入证书身份，错误 URI/缺失 URI/不可信链都拒绝。Capture 前还执行 GetInfo 和真实链接版本 major 协商；它是另一个兼容门，不替代 mTLS。

## 15.10 安全边界与运维可观测性

| 资产/威胁 | 当前控制 | 剩余边界 |
| --- | --- | --- |
| CA/leaf 私钥 | 同一 Kubernetes Secret、ECDSA P-256、随机 serial | namespaced Role 无 resourceNames；能读 Secret 者可冒充共享组件 |
| 伪造 Agent/Server | CA chain、固定 URI、EKU、TLS1.2 | 固定 URI 不是每节点/每 Pod/每用户身份 |
| CA 轮换中间断 | trust 双 CA、旧 leaf 保留、两阶段 Ready/fingerprint gate | 依赖 Secret mount 与 rollout 正常；真实集群尚未执行 rotation |
| 并发覆盖 Secret | 原 resourceVersion、RetryOnConflict、重启恢复 | 非 Conflict/AlreadyExists 等路径可能等下一轮 |
| 恶意用户跨 namespace 调 Agent | Server 先做 SAR，Agent NetworkPolicy 辅助 | client key 泄露可冒用 Server，影响可跨所有目标 namespace |
| 证书轮换无感知 | phase/指纹 annotations、后台错误日志、Pod Ready | 没有专门 TLS metrics/events；需查 workload/Secret 元数据和日志 |

Agent hostNetwork 使部分 CNI 不执行其 NetworkPolicy，所以 mTLS 是必须的最后边界。Chart Agent 不自动挂载 SA token，但高主机权限意味着私钥保护、节点 seccomp 和 Server 防护属于同一跨 namespace 信任域。

运维检查不得打印 ca.key/tls.key/client.key。应检查 Secret phase、workload template/Pod annotations、NotAfter 和 Ready，不将 PEM/kubecfg/token/PCAP 上传到 CI artifacts。当前没有成功续期/轮换的专门结构化 audit。

## 15.11 测试：真实 TLS 握手与未执行集群边界

| 测试层级 | 文件/场景 | 能证明什么 |
| --- | --- | --- |
| Unit：签发/续期 | `internal/platformtls/manager_test.go` 的 `TestEnsureIsIdempotentAndIssuesFixedURIIdentities`、`TestEnsureRenewsLeafCertificatesAndRetainsCA` | 固定 URI/EKU、幂等、61 天后两 leaf 同时续期且 CA 不变 |
| Unit：状态机 | `TestEnsureCARotationPersistsThreePhases`、`TestEnsureCARotationWaitsForReadyPodsAtEachPhase`、`TestEnsureRotationRequiresActiveRunningReadyPods` | CA0→双 CA→CA1 leaves→单 CA；无 active/非 Running/全删除 Pod 等 gate |
| Unit：恢复 | `TestEnsureResumesRotationRolloutAfterRestart`、`TestEnsureRenewalRolloutRecoversAfterWorkloadUpdateFailure`、`TestEnsureSecretRecreationRollsExistingWorkloads` | 从持久 Secret 恢复，不依赖内存；workload 更新失败后续滚 |
| Unit：异常/格式 | `TestEnsureBadCAPrivateKeyStartsStagedRotation`、`TestEnsureRotationReencodesPEMWithoutTrailingNewline` | missing/corrupt/mismatched key 进入 trust；PEM 重新编码避免粘连 |
| Unit：并发 | `TestEnsureRenewalUsesOneGetAndOriginalResourceVersion`、`TestEnsureConflictPreservesConcurrentMetadata` | 原 RV、冲突 refetch、并发 metadata 保留 |
| Go mTLS handshake | `TestEnsureMixedOldAndNewLeavesCompleteMutualTLSHandshakes` 使用 `net.Pipe` 上真实 `tls.Server/tls.Client.Handshake` | old Agent+new client、new Agent+old client、new+new 在双 CA 下均成功；不是仅比较证书字段 |
| gRPC/loopback mTLS | `internal/agent/rpc/service_test.go` 的 fixed/wrong/missing URI、无 client cert 测试 | 真实 Agent RPC server/client 握手的接受/拒绝 |
| Controller integration | `internal/controller/session_controller_test.go` 的 `TestAgentClientUsesMTLSInfoHandshakeAndPropagatesStreamDataAndErrors`、wrong Agent URI | loopback mTLS GetInfo/Capture/Info/packet/Stats/终止错误，错误 Agent URI 拒绝 |
| CI | GitHub Actions run `46926038596` 在 `3d9b72e` 的 unit/race 与其余三 job SUCCESS | 当前执行基线；不是 CA rotation 集群证据 |

**真实集群 CA rotation 仍 NOT VERIFIED。** fake Kubernetes 的 Pod Ready、Go `net.Pipe` 和 loopback mTLS 不能证明真实多节点 DaemonSet/单副本 Deployment 滚动、Secret volume 传播、CNI NetworkPolicy、流量持续性和旧 CA 实际移除后的行为。真实集群 uninstall、kernel matrix、Wireshark 与未执行平台组合也不是本卷证据。30 分钟 acceptance 和 90 秒 overload 来自独立性能 harness，不在上述 CI 四 job 中，也不能替代真实 CA rotation。

## 15.12 已知限制与后续修正

1. **无热加载**：证书更新必须 rollout；直接更新 Secret 而不运行 Manager 不会让现有 gRPC 两端换证。
2. **小时级等待**：Ready gate 不满足时无 call 内 watch/backoff，最坏等下一次小时 Ensure；重启也可触发恢复。
3. **gate 是间接证据**：只查 Running/Ready/annotations，不查挂载字节和 workload observedGeneration；需要真实轮换验证挂载时序。
4. **启动竞争**：GET NotFound 后 Create 的 AlreadyExists 不由 RetryOnConflict 自动处理；本轮失败，下轮/重启恢复。
5. **无专用指标/audit**：后台只有错误日志；正常 trust/leaves 等待不记 error，需主动观察 phase 与 fingerprints。
6. **RBAC 范围**：TLS Role 的 secrets 权限未限 resourceNames，Server SA 是 namespace 级敏感主体。
7. **共享凭据影响面**：Server client key 泄露可冒用 Server 跨 namespace 调用 Agent；若需按节点/用户隔离，必须另做身份和授权设计。
8. **真实轮换未执行**：后续验证必须覆盖 trust/leaves/stable 每一步的实际 Secret mount、所有节点混合 old/new leaf 的 Capture/Stop、单副本 Server 重启、旧 CA 移除及失败恢复，并保存不含私钥的证据。

主要事实来源：`internal/platformtls/manager.go`、`manager_test.go`、`internal/agent/rpc/server.go`、`service_test.go`、`internal/controller/agent_client.go`、`session_controller_test.go`、`cmd/kubecap-server/main.go`、`cmd/kubecap-agent/main.go` 和 `charts/kubecap/templates/{tls,server,agent,rbac}.yaml`。
