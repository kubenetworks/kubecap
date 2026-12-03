---
title: 已知限制、偏差与后续项目边界
date: 2026-12-03
status: 当前实现（as-built）
scope: 当前实现的正确性、安全、语义、运维、UI、测试限制及有优先级后续工作
source_baseline: f8d7130aa06992aaac88fc354b26e165d039bf8f
---

# 20. 限制与路线图

## 20.1 目的、输入、输出与非目标

本分册是当前实现的限制登记册，不把限制改写为理想保证，也不因最终审查 READY 而删除非阻断后续项。输入是当前源码、测试、总规范、研究材料和最终审查；输出是每项偏差的影响、分类、所需处置和独立后续项目边界。

| 分类 | 本文含义 |
| --- | --- |
| **必须后续修正** | 可能产生错误结果、错误状态或合同歧义；需要代码/协议修正和针对回归，或明确缩小公开保证。 |
| **当前安全限制** | 已有控制但仍有撤权、权限、暴露或硬化窗口；不得宣称不存在风险。 |
| **语义差异** | 不同观测点/格式/生命周期的可解释差异，本身不是独立缺陷；调用方必须按实际语义使用。 |
| **无害差异** | 可造成多空页、额外 rollover 等可预测现象，但客户端正常处理即可，不要求产品修复。 |
| **功能/运维限制** | 当前能力或保证较弱，是否需要新项目取决于明确需求，不是既有 PASS 的反证。 |
| **测试/证据缺口** | 未执行、未覆盖或 fixture 失败；不能推断产品缺陷，也不能宣称 PASS。 |

非目标：在本分册实施修复、扩大子项目 A、实现 B/C/D TLS 解密、设计 Server HA、加入新协议/数据库或承诺未测平台。相邻事实见[Web](16-web-analyzer.md)、[CLI/部署](17-cli-and-deployment.md)、[运维](18-observability-and-runbook.md)、[验证](19-verification-and-acceptance.md)和[总规范](../technical-spec.md)。

## 20.2 必须后续修正：正确性与合同

| ID | 当前实际行为与影响 | 所需修正/验收 |
| --- | --- | --- |
| COR-01 eBPF CIDR family | config 只保存 prefix bits/address bytes，不保存地址族；C 用当前包 family 限 bits 后直接比字节。`/0` 可跨 IPv4/IPv6，短 prefix 也可能按同字节跨族误匹配。 | **必须修正**：ABI/C 比较保留并校验 family；增加 `/0`、IPv4/IPv6 同字节、双引擎对照回归。当前不得声称只匹配原族。 |
| COR-02 Session detail guard | Session 下拉切换不递增 detailRequest；旧 Session pending detail 可在新 Session 下重新 setSelected。namespace/logout 已有 guard，但此序列无测试。 | **必须修正**：把 Session identity 纳入 detail 失效；覆盖“选择 A→请求挂起→切 B→A 成功/失败”两条路径。 |
| COR-03 start deadline | 仅在 coordinator 入口检查；合法 pending 等前任超过 deadline 后仍可激活。当前是 admission deadline，不是 activation hard deadline。 | **必须消解合同偏差**：若要求激活截止，pending context 必须携 deadline并测试等待期到期；若只保留准入语义，必须明确修改公开合同，不能继续暗示激活硬截止。 |
| COR-04 非受控 clean EOF | Info 后 engine nil→EOF 时只 AgentStreamEnded/无 backfill reconnect，不因 EOF 本身 latch unknown。生产引擎通常不主动 nil 结束，但协议路径存在。 | **必须明确并修正/缩小保证**：定义意外 EOF 是否 unknown；若属于不可判定交付则 latch 并回归。不能宣称所有非受控结束都 unknown。 |
| COR-05 WorkloadMismatch | terminal recognizer 列出该 reason，但无产生分支；也没有独立持续检查 Pod owner 是否仍匹配 Policy workload。 | 若公开需要该防线，**必须实现 owner 检查、reason 产生和重建测试**；否则从可发生保证中删除。不能把白名单存在当覆盖。 |
| COR-06 GapRange JSON casing | Server 直接序列化无 JSON tags 的 `GapRange`，嵌套成员实际为大写 `Generation/FromSequence/ThroughSequence`；浏览器读取小写 `generation/fromSequence/throughSequence`。任何非空 `ranges` 都直接返回且不回退顶层字段，真实单代和多代 Hub compacted Gap 可匹配零行却仍显示成功恢复。小写 Vitest fixture、顶层 Server 测试、无 ranges 的 Playwright legacy gap 和零-gap acceptance 均未覆盖真实路径。 | **必须修正**：为 GapRange 添加明确小写 JSON tags 或引入共享 wire DTO；增加真实 Server JSON→浏览器 recovery 回归，分别覆盖单代和多代 compacted gaps。不得把小写目标合同写成当前 Server 行为。 |

这些问题不以当前 CI 成功为已修复证据。最终审查的 0 个阻断项表示该审查范围可合并，不表示上述已知限制消失。

## 20.3 采集、Stats 与协议的语义差异/限制

| ID | 当前行为 | 分类与调用方约束 |
| --- | --- | --- |
| CAP-01 GetInfo 静态能力 | EBPF 只等于 BTF 文件可 stat；libpcap 只查 tcpdump/nsenter/ip。 | 当前限制；不是 memlock/verifier/ring/TC/netns/BPF 的端到端证明。显式 ebpf 可失败。 |
| CAP-02 libpcap 早 Info | FindPID/cmd.Start/global header 前发 Info，初始 linkType=0，hostInterface 是请求值。 | 语义差异；Running+Info 不证明 tcpdump ready，真实包 linkType 才是权威。 |
| CAP-03 跨引擎 Received | libpcap 包含全部已解码 PCAP 包；eBPF 只含内核过滤/限速、成功 reserve/read且 UUID/gen 匹配记录。 | 语义差异；不能用 Received-Sent 推全网卡丢包。 |
| CAP-04 RingBufferDropped | eBPF 是 ring reserve；libpcap 复用字段承载 tcpdump kernel drops。 | 语义差异；名称相同不表示同一内核对象。 |
| CAP-05 Sent | 两侧都是成功写引擎输出 channel，不是 Controller 收到或 ClickHouse 确认。 | 语义差异；RPC transport drop 另入 QueueDropped，Sent 不回减。 |
| CAP-06 sequence 洞 | eBPF 在内部 queue 前分配，libpcap 在限速前分配；内核过滤/ring reserve 失败可尚未分配用户态序号。 | 语义差异；序号不连续不单独证明 WebSocket gap。 |
| CAP-07 过滤 parity | libpcap 把 CIDR 原文交 tcpdump；eBPF 规范化并简化字节解析。raw BPF 只能 libpcap，Server不预编译其语法或限制长度。 | 当前限制；除 COR-01 外不承诺任意 cBPF 等价，raw BPF错误可延后到tcpdump。 |
| CAP-08 协议解析覆盖 | eBPF 启用结构化过滤时不解 VLAN、IPv4 分片、IPv6 扩展头；无过滤可接受非 IP。libpcap any强制LINUX_SLL，不支持SLL2输出。 | 当前限制；这些包可能不匹配，需独立覆盖而非推定支持。 |
| CAP-09 target locator | 只接受 qualified 64-lowercase-hex和已知 cgroup 前缀；多 PID 返回第一个，不报歧义；扫描无 context。 | 当前限制；runtime/cgroup 变体不能推断支持。 |
| CAP-10 TC 外部竞争 | attachMu 只串行 KubeCAP；外部 priority 冲突不自动重试。 | 当前限制；避免误删外部 filter，运维需处理冲突。 |
| CAP-11 stale cleanup | 只删类型 BpfFilter 且名称精确 `kubecap`；旧 `capture_ingress/egress` 名不删，clsact/外部 filters 不删。 | 有意的安全边界；旧名称残留需独立迁移方案，不能扩大清理范围后误删。 |
| CAP-12 auto fallback | 只有 auto、首事件前、CapabilityError、未取消且 libpcap 可用才回退；late error 不起第二引擎。detach/rollback可使共享Manager sticky terminal。 | 正确设计边界；显式 ebpf 不静默降级，late failure 走新代重连并可能影响后续eBPF。 |
| CAP-13 协议范围 | 基础 Ethernet/SLL、IPv4/IPv6/TCP/UDP/ICMP、HTTP/1.x、DNS；Upgrade/CONNECT 后 opaque。 | 当前范围；不是 Wireshark 全协议、HTTP/2、gRPC 或 TLS 明文分析。 |
| CAP-14 target 限制 | hostNetwork 目标拒绝，Windows/非 Linux Agent 不支持。 | 当前安全/平台边界；不得退化为整节点抓包。 |
| CAP-15 eBPF 时钟 | 每包分发成对读monotonic/realtime并转UTC，不是启动时固定offset；读钟错误为Manager terminal。 | 当前实现与旧设计的差异；该逐包语义不是缺陷，但不能写成固定偏移保证。 |
| CAP-16 libpcap Stats | 周期Stats非阻塞，消费者未ready可省略累计快照；终止Stats另有10s预算。 | 语义差异；省略快照不等于计数清零，最终/下一累计快照才是后续观察点。 |

## 20.4 Ingestion、重组与生命周期的限制

| ID | 当前行为 | 分类/后续边界 |
| --- | --- | --- |
| LIFE-01 lazy expiry | 2 分钟 idle 只在 Accept/AcceptSegment/HasConnection/DNS 入口触发；无后台 sweeper，完全无调用靠最终 Close。 | 当前限制；不是到期时刻立即释放保证。 |
| LIFE-02 逻辑内存 | Server-global 512MiB 是 reservation ledger，含多种 metadata但不等于全部 Go heap/RSS。 | 语义差异；不能替代 RSS/容器 limit 监控。 |
| LIFE-03 final flush | FinalFlushTimeout 限制写 context，但最后 `<-pumpDone` 无独立额外 deadline；自定义 CancelCapture 不关 input 可超过预算。 | 当前限制；生产依赖 Agent channels 正常关闭，后续可加独立 wait deadline并测试。 |
| LIFE-04 多表确认 | packets→raw→messages 无事务；前序表可部分落库，整批失败仍计 write/abandoned。 | 架构语义；稳定 key+canonical read 缓解，不能宣称原子。 |
| LIFE-05 Session counters | 是跨代定期投影；Agent Received max 规则可使 Received≠Written+Dropped；不是每批写 status。 | 语义差异；transportLossUnknown 独立且永不清零。 |
| LIFE-06 status conflict | 只有 setSessionStatus/updateActiveStatus 内 RetryOnConflict；初始化、generation metadata/status 直接写并把错误交给外层。 | 当前重试边界；不能宣称所有写都有函数内 conflict retry。 |
| LIFE-07 Session GC | Session 无 Policy ownerReference且已有 refs 清空；删除 Policy/Pod 不靠 GC 删 CR。 | 有意避免接管/GC 竞争；历史对象保留需独立生命周期管理。 |
| LIFE-08 重连 | 旧 stream/ingestion 先完全结束再新 generation；不补抓断流窗口，attempt 不因 Running 显式重置。 | 当前语义；浏览器只能补已持久化部分，不能补未抓到流量。 |
| LIFE-09 Gap 来源 | Hub Gap只表示subscriber queue overflow；Agent reconnect不自动合成Hub Gap，而由Degraded/generation/unknown和浏览器full-Session reconciliation表示。 | 与旧设计的语义差异；不能把任何断连都解释成已收到Gap。 |

## 20.5 CRD、ClickHouse、查询与 raw 的限制

| ID | 当前行为 | 分类/影响 |
| --- | --- | --- |
| STORE-01 direct-write 校验 | 直接 K8s 写可绕过 Server 的 CIDR、协议、端口关系、BPF/mode、snapLen MaxUint32 校验，延后到 InvalidConfiguration。 | 当前限制；生产应走 Server API。当前无 webhook，强化 CEL/webhook是独立项目。 |
| STORE-02 Session spec | 无 CRD CEL immutability；UID/node 靠 reconciler，policyRef 有意可变。 | 当前实现约束；不能写成 API 层全面不可变。 |
| STORE-03 migration | 只有 CREATE IF NOT EXISTS 和 MODIFY TTL；无 schema version、通用列/ORDER BY/engine/partition 自动迁移。 | 升级限制；旧 schema 必须显式迁移，不能只改 CREATE。 |
| STORE-04 canonical raw 时间窗 | raw CTE 可从已选 key 的时间窗外版本选 canonical raw，再由 selected_packets 控制可见性。 | 重试去重语义；不是改写事件时间。 |
| STORE-05 ExportCoverage | 保留方法的 LinkTypes 来自 raw；生产 StreamExport 还检查 metadata，HTTP 不做独立 preflight。 | 语义差异；两方法不能互换宣称相同 preflight。 |
| STORE-06 nextCursor | 返回数等于 limit 就给 cursor，恰好末页也可能多给一次空下一页。 | **无害差异**；客户端必须容忍空页，无需为正确性强改。 |
| STORE-07 raw/metadata TTL | raw 默认 24h，metadata/messages 默认 168h；详情存在不蕴含 raw 存在。 | 有意保留边界；不是丢失计数错误，运维需解释。 |
| STORE-08 accepted records | 重复写/重试成功重复计数，不等于 canonical unique rows；merge 不及时去重。 | 语义差异；读取必须显式 canonicalization。 |
| STORE-09 可用性 | Server 固定单副本；demo ClickHouse 单副本、20Gi PVC、非 HA。 | 当前架构限制；HA 需要独立设计，不能并入 A 的完成声明。 |
| STORE-10 raw 关闭 | storeRaw=false 只抑制新代 raw，metadata/messages仍写；不回溯修改旧 raw。 | 有意语义；storeRaw 参与 config hash并 rollover，属于可预测差异。 |
| STORE-11 lastStatsTime | 当前CaptureSession Go类型/CRD没有旧设计中的lastStatsTime字段。 | 文档漂移已按源码消解；不能从旧设计读取或写入该字段。 |

## 20.6 安全、认证与网络安全限制

| ID | 当前风险窗口 | 分类/处置原则 |
| --- | --- | --- |
| SEC-01 bearer/session 生命周期 | TokenReview 仅登录；短 token 提前过期/吊销后 opaque session仍可到固定 8h；Server 重启全部失效。 | 当前安全限制；更强约束需独立会话过期/撤权设计，不能声称跟随 bearer expiry。 |
| SEC-02 SAR cache | allow/deny 都缓存 30s，API error不缓存；RBAC 变化最长受旧缓存影响约 30s。 | 当前撤权窗口；撤权流程必须考虑。 |
| SEC-03 WebSocket 复核 | 认证/SAR/session membership只在握手，连接期间不周期复核。 | 当前撤权窗口；长时间连接的强制回收需另行设计。 |
| SEC-04 登录 peer | 只用 RemoteAddr，不信 X-Forwarded-For；Ingress 后可能共享额度，peer map有界且 lazy sweep。 | 当前限流语义；不能称为真实客户端 IP 限流。 |
| SEC-05 forwarded origin | 同源 scheme只看 req.TLS，不读 Forwarded/X-Forwarded-Proto；TLS proxy必须精确 ALLOWED_ORIGINS/SECURE_COOKIES。 | 部署安全前置条件；不是自动 proxy 发现。 |
| SEC-06 delegated Agent auth | Agent 只认共享 Server client credential和固定 URI，不执行用户/namespace SAR，不校验 pod_uid/container_id 授权。 | 高影响边界；credential 泄露可跨目标 namespace 采集，Server 是唯一策略执行点。 |
| SEC-07 admin metrics | PodIP 明文无认证，默认同 namespace Pod可访问；无 metrics Service/Monitor。 | 当前暴露边界；需受控 scrape和网络设计，不能公网暴露。 |
| SEC-08 Server 硬化 | 未显式 allowPrivilegeEscalation=false、readOnlyRootFilesystem、cap drop、seccompProfile。 | 非阻断硬化项；不能宣称这些字段已配置。 |
| SEC-09 Agent 硬化 | root+hostPID+hostNetwork，显式多 capabilities，未 drop ALL；privileged选项进一步扩大。 | 高权限必要边界；最小化需真实内核/seccomp回归。 |
| SEC-10 seccomp 前置 | Localhost profile必须逐节点预装；Chart不写节点，Kind自动安装。 | 生产 MUST 前置；未准备节点不是受支持环境。 |
| SEC-11 hostNetwork NetworkPolicy | 部分 CNI 不执行 hostNetwork Pod policy；Server egress也有任意目的地端口规则，无全 namespace default-deny。 | 当前网络限制；mTLS必须保留，更严格组织策略由平台补充。 |
| SEC-12 demo ClickHouse | unauthenticated default user，只靠 NetworkPolicy，无 resources/securityContext。 | 仅评估；生产应使用 authenticated external ClickHouse。 |
| SEC-13 audit 范围 | 无成功 login/logout、普通读取、SAR拒绝事件；login_failure identity/namespace为空。 | 可见性限制；扩大前必须做隐私/基数评审。 |
| SEC-14 live 脱敏 | 即使有 viewpayload，WebSocket也始终脱敏；raw/full detail仅历史授权路径。 | **有意安全差异**，不是 live 功能缺陷；不要为便利绕过。 |

## 20.7 运维、CLI、镜像与 PCAP 限制

| ID | 当前行为 | 分类/后续需要 |
| --- | --- | --- |
| OPS-01 未接线指标 | active_captures、agent_reconnects、agent_fallback、tcpdump_exits、ClickHouse batch-size/write-latency没有生产调用；vector缺失不是零。 | **可观测性缺口**；后续接线必须有生产路径测试。 |
| OPS-02 drop labels | rate_packet/rate_byte折叠为 packets_dropped reason=other。 | 可观测性偏差；如需细分，同步 allowlist/测试，不能查询不存在 label。 |
| OPS-03 纯默认存储 | embedded=false且dsn空，纯默认 values启动失败。 | 部署前置条件；必须选 external或demo，不能称开箱即用完整平台。 |
| OPS-04 镜像一致性 | Server/Agent独立 latest/tag不保证同 release；运行时只挡跨 major。 | 发布限制；应固定 digest和同源链接版本。 |
| OPS-05 release parser | major-only，不是完整 SemVer；不校验后续段或前导零归一化。 | 当前兼容语义；强化 parser需版本兼容评审。 |
| OPS-06 direct TLS flags | 只有 certificate-authority用于 direct HTTPS；insecure/tls-server-name不复制。 | 当前 CLI限制；不要推断 Kubernetes flags全部继承。 |
| OPS-07 direct base path | 绝对 API path ResolveReference丢弃 direct URL base path。 | 当前限制；仅根路径 Server URL适用。 |
| OPS-08 双义 flags | policy的server/token与其他命令不同；list/delete默认目标namespace易误用。 | 接口语义；自动化必须显式 namespace/token-file。 |
| OPS-09 port-forward 期限 | ready/close各10s，但Service/Pod discovery无统一全操作 deadline。 | 非阻断后续项；增加统一 context并测慢 API。 |
| OPS-10 本地 binary | 既有 `bin/kubecap`可能是旧产物。 | 验证卫生；只使用当前源码构建和链接身份。 |
| OPS-11 PCAP orphan spool | 正常路径会remove/release；进程/container restart后的同Pod orphan reclaim、unlink失败/物理占用报告未硬化。 | 运维后续；不能宣称重启后所有物理占用有审计。 |
| OPS-12 PCAP progress | 无 per-export write/progress deadline处理 stalled client；应用HTTP无整体Read/WriteTimeout。 | 运维后续；copy失败会abort，但等待进度仍可能拖延。 |
| OPS-13 文件系统 | 逻辑aggregate不含全部物理开销；emptyDir默认2GiB cap，但ephemeral-storage requests和filesystem headroom需另评估。 | 容量限制；逻辑 reservation不是完整物理账本。 |
| OPS-14 PCAP manifest | 没有manifest endpoint/sidecar/trailer；只有纯PCAP和两个coverage headers。 | 当前合同/功能限制；若需要manifest必须新增版本化契约。 |
| OPS-15 真实升级/卸载 | CLI只额外删两个CRD；standalone Helm保留crds；PVC/数据/namespace保留。真实环境未执行。 | 当前语义+证据缺口；失败时可能release已删而CRD清理失败。 |

## 20.8 UI 与恢复限制

| ID | 当前行为 | 分类/用户影响 |
| --- | --- | --- |
| UI-01 普通单页 | packet snapshot只有200，messages也只有200；无普通上/下页，自动cursor仅recovery。 | 功能限制；API cursor存在不等于UI完整分页。 |
| UI-02 message filters | 只传session/generation/protocol/from/to，不继承workload/pod/IP/port/q。 | 功能限制；packets和messages结果可不同是有原因的。 |
| UI-03 recovery 无时间界 | 行/gap queue有界，但从epoch到now全cursor扫描，range在浏览器筛选，无页数/请求数/deadline。 | 资源限制；不能称time-bounded recovery。 |
| UI-04 packetSequences | 只显示文本，不可点击跳包。 | 功能限制；测试名“packet links”不构成链接证据。 |
| UI-05 auth UX | expires不驱动前端定时登出，api client不统一把401转登出。 | UX限制；实际授权由Server拒绝。 |
| UI-06 Policy UI | 只创建和数量提示，无详情/编辑/删除，也没有raw BPF编辑框；CLI提供完整策略操作。 | 功能限制；不能宣称Web有完整CRUD或全部Policy字段编辑能力。 |
| UI-07 live 范围 | `All sessions (live off)`不建socket；一次只订阅一个Session。 | 当前交互边界；不是全Session聚合live。 |
| UI-08 pause | 只冻结pausedView，后台Map/Server采集继续。 | **无害且有意差异**；不是暂停抓包按钮。 |
| UI-09 snapshot 合并 | 旧snapshot只upsert，5000行保留最新；成功N loaded是有界窗口新增key数。 | 语义差异；不是历史缺口总数证明。 |
| UI-10 Session detail | 见 COR-02。 | **必须后续修正**，不属于普通UX限制。 |
| UI-11 compacted Gap recovery | 真实 Server JSON 的嵌套大写成员与浏览器小写读取不一致，非空 ranges 不回退顶层；单代/多代均可能错误完成为空恢复。见 COR-06 和第 11 卷第 5.3 节。 | **正确性缺口**，不能由无 ranges 的 legacy Playwright gap 或小写合成 fixture 宣称通过。 |

## 20.9 测试维护与未验证矩阵

| ID | 当前缺口 | 证据规则/后续 |
| --- | --- | --- |
| TEST-01 可选 Node fixture | `api.test.mjs:37`把PCAPExport object当Blob，当前RED；CI/Vitest不包含。 | 修为`.blob`后单独执行；不是产品export回归证据，不得宣称所有Web测试通过。 |
| TEST-02 kernel matrix | Linux 5.8/5.15/6.1/6.6 × amd64/arm64八行全 NOT EXECUTED/NOT VERIFIED。 | 真实VM/bare metal+BTF+Agent eBPF+Kind capture；拒绝no tests to run。 |
| TEST-03 Wireshark | 仅tcpdump实际读PCAP，GUI/CLI Wireshark未执行。 | 记录版本/命令，打开正常/截断/缺口语义样本。 |
| TEST-04 真实生命周期 | 真实uninstall/PVC retention、真实CA rotation未执行。 | 真实集群执行成功与失败分支，不以fake/Go握手替代。 |
| TEST-05 环境矩阵 | 其他CNI/Ingress、privileged amd64、其他kernels/build/platform、其他ClickHouse版本未形成证据。 | 每个组合独立执行；6.8 arm64 Kind不能外推。 |
| TEST-06 CI 性能边界 | 当前run 46926038596不跑30min acceptance/90s overload；最终性能来自独立Kind。 | 不写成CI性能PASS；保留独立运行映射。 |
| TEST-07 overload live | overload无live recorder，零live字段不是零丢失/低延迟证明。 | live结论只引用acceptance/probe。 |
| TEST-08 针对缺口 | 缺CIDR跨族、pending期间deadline、Session切换detail，以及真实 Server JSON→浏览器的单代/多代 compacted Gap recovery 等专门回归。 | 随对应修正新增，不先写成已覆盖。COR-06 必须执行真实 Server JSON→浏览器链路；小写合成 fixture、顶层 Server 单测和 legacy 无 ranges Playwright 不足。 |
| TEST-09 跨引擎矩阵 | VLAN/IPv6扩展头/分片、tcpdump/libpcap多版本和全量filter parity未覆盖。 | 只有明确支持的组合才可进入支持矩阵。 |
| TEST-10 已分诊 parser/test 小项 | 保留direct mode-boundary、cgroup-v1 fixtures、TCP single-bit/zero、correlation-slot clearing、strict chunk framing policy、零计数DNS STATUS/NXRRSET labels。 | 非阻断维护项；分别补测试/明确策略，不宣称完成。 |
| TEST-11 文档/兼容清理 | normalized-sequence GoDoc、Published counter文案、废弃兼容字段仍需整理。 | 非阻断维护；改变公开语义需兼容评审。 |
| TEST-12 性能优化证据 | allocation/copy/ticker和JSON round-trip优化尚无必须实施的benchmark结论。 | 只能在benchmark支持下进行，不为“优化”改变正确性。 |
| TEST-13 证据保存 | 最终性能本地目录易失，CI artifacts仅7天。 | release需持久去敏归档；不上传token/kubeconfig/私钥/PCAP。 |

当前 CI run 46926038596 在 `3d9b72e` 四 job SUCCESS，最终默认 acceptance/overload独立运行PASS；这些事实不消除以上任何 NOT VERIFIED。

## 20.10 无害差异与必须修正的明确分界

| 现象 | 结论 |
| --- | --- |
| 恰好末页仍给nextCursor，下一页为空 | 无害差异，调用方容忍即可。 |
| storeRaw变化触发新generation | 有意的配置一致性差异，保证处理上下文不混写。 |
| raw先TTL、metadata仍在 | 有意保留策略，不是正确性缺陷，但必须展示raw缺失。 |
| pause仍接收和写库 | 有意的显示语义，不是采集控制缺陷。 |
| live永远脱敏 | 有意安全边界，不应为功能便利削弱。 |
| CIDR跨族、旧Session detail回填、GapRange 大小写导致的空恢复假成功 | **正确性缺口，必须后续修正**，不能归入无害差异；COR-06 还需真实单代/多代 Server JSON→浏览器回归。 |
| 声明指标未接线、audit范围窄 | 不直接产生错误抓包，但会误导运维；属于必须如实暴露的可观测性缺口。 |
| RED fixture、未执行矩阵 | 测试/证据状态，不自动证明产品错误，也绝不等于PASS。 |

## 20.11 后续项目优先级与严格边界

以下均为独立项目，不是当前 A 已完成范围，也不要求在本轮实施。

### P0-A：A 内正确性收口

**范围**：COR-01至COR-06；保持现有 API 资源、双引擎和协议范围，不加 TLS/HTTP2/HA。

- CIDR family：定义 ABI 兼容/对象重生成、C比较、unit+特权veth+跨族回归。
- Session detail：最小化失效 guard，补 deferred success/error测试和Playwright可行路径。
- deadline/EOF：先决定真实公开合同，再实现pending deadline或明确admission-only；意外EOF按不可判定交付处理或明确缩小保证。
- WorkloadMismatch：实现检查或删除不可达保证，不能保留含混状态。
- GapRange JSON casing：为 GapRange 增加明确小写 JSON tags 或统一 wire DTO；以真实 Server JSON→浏览器测试分别覆盖单代和多代 compacted gaps，验证应恢复行而非仅“恢复完成”。不能用无 ranges 的 legacy Playwright、纯小写 fixture 或零-gap acceptance 代替。
- 完成门：每项对应源码SHA、单测/race、相关Kind证据；失败则保持NOT VERIFIED。

### P1-A：验证完成与测试卫生

**范围**：TEST-01至TEST-09；修 RED fixture、执行八行kernel、Wireshark、真实uninstall/CA、目标环境矩阵。不得用新增产品能力替代证据。

完成门：真实命令/输出/退出码/环境绑定SHA；空测试和Skip不算；性能仍用默认资格。该项目可以得出“缩小支持声明”的结论，但不能无证据扩大。

### P1-B：安全与可观测性硬化

**范围**：SEC-01至SEC-13、OPS-01/02；生产接线六个指标、drop label一致性、受控admin scrape、会话撤权语义、Server/Agent Pod硬化和audit评审。

边界：不取消固定URI mTLS，不把payload/token/identity引入metric labels，不默认扩大Agent权限，不让demo成为生产默认。任何会话/WebSocket周期复核需评估负载与兼容性；seccomp/cap变化必须真实节点验证。

### P2-A：导出与 CLI 运维韧性

**范围**：OPS-06至OPS-15、LIFE-03；PCAP orphan reclaim、unlink/物理占用报告、per-export progress deadline、ephemeral-storage建议、port-forward统一deadline、direct URL/TLS明确行为。

边界：保留单查询snapshot、pre-commit spool、coverage headers和授权；不引入任意manifest字段或后台无界清理。每个新清理器必须有并发/重启/失败注入测试和磁盘所有权规则。

### P2-B：浏览器规模与现有功能完整性

**范围**：UI-01至UI-07及LIFE-08的可见性；普通分页、message filter一致性、recovery页数/时间预算、可点击关联包、auth到期UX、现有Policy API的编辑/删除界面。

边界：复用完整包/消息key和auth/namespace epochs；pause不暂停Server；live保持单Session和脱敏；若把range下推Server，必须新增有界查询合同和跨代cursor测试，不得只把浏览器扫描换成无界SQL。

### P2-C：存储升级与保留治理

**范围**：STORE-01至STORE-10、LIFE-07；显式schema migration、旧表检查、CRD校验增强、Session历史保留策略。

边界：不假设多表事务，不依赖merge去重；新列/键/TTL必须有真ClickHouse测试和回滚/重试方案。Server HA、跨集群归档、新数据库是另外的设计项目，不属于本项。

### P3：benchmark 驱动优化与维护

**范围**：TEST-10至TEST-12、文档/兼容字段清理和allocation/copy/ticker/JSON优化。先建立基准和正确性对照，再改实现；不得以性能为由削弱预算、复制所有权、终态交付或脱敏。

## 20.12 后续项目状态机、owner 与清理

```text
已登记 -> 独立规格/威胁与兼容评审 -> 实现 -> unit/race/integration
       -> 目标 Kind/真实环境执行 -> 证据去敏归档 -> 验收/发布
任一等待：保持当前限制与 NOT VERIFIED，不写成已实现
任一失败：记录 FAIL，保留可复现输入；修复后从对应阶段重跑
任一取消：不扩大A声明；回滚产品变更，清理临时集群/容器/spool
```

产品 owner 负责正确性和兼容；安全 owner 负责授权、凭据、隐私；测试 owner 负责非空选择与原始结果；平台 owner 负责节点、ClickHouse、Ingress和真实生命周期；release owner 负责SHA/镜像/证据映射与去敏。文档变更不能替代对应 owner 的执行证据。

## 20.13 具体修正顺序示例

以 COR-01 为例，当前 `CapturePolicy` 含 IPv6 `/0` 时，eBPF 可能把 IPv4 包也判为匹配。合格后续项目必须先在 Go config 与 C ABI 中保存地址族，再重新生成 amd64/arm64对象，添加 IPv4/IPv6 `/0` 和同前导字节短prefix测试，最后在特权veth上证明只匹配原族并跑Kind eBPF/libpcap对照。只修改文档、只测libpcap或在6.8 arm64单环境成功都不能关闭整个矩阵。

以 COR-02 为例，回归必须挂起Session A的detail Promise，切换到B后分别让A成功和失败，验证B的selected/detailPending/error均不被A改写；随后执行Vitest、Web build、Playwright和CI。当前代码尚未执行此修正。

## 20.14 当前结论与源码/证据索引

当前可合并状态不等于无限制：P0正确性项仍需修正，安全/运维/UI存在明确边界，完整A验收仍 NOT VERIFIED。任何后续完成声明都必须同时更新[验证分册](19-verification-and-acceptance.md)和对应as-built行为，不得从历史设计反推实现。

一手依据：[eBPF config](../../internal/agent/ebpf/config.go)、[eBPF C](../../internal/agent/ebpf/bpf/capture.c)、[Agent coordinator](../../internal/agent/rpc/coordinator.go)、[Agent client](../../internal/controller/agent_client.go)、[Ingester](../../internal/ingest/ingester.go)、[ClickHouse Store](../../internal/storage/clickhouse/store.go)、[查询](../../internal/storage/clickhouse/query.go)、[Web App](../../web/src/App.tsx)、[RED fixture](../../web/src/api.test.mjs)、[Chart values](../../charts/kubecap/values.yaml)、[最终审查](../../.superpowers/sdd/final-current-review.md)、[kernel matrix](../../tests/e2e/kernel-matrix.md)。
