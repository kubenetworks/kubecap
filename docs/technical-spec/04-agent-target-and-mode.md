---
title: Agent 目标定位、公共采集契约与模式选择
date: 2026-12-03
status: 当前实现（as-built）
scope: CapturePolicy 到采集请求的默认化和校验、公共事件模型、模式矩阵、Composite 回退、容器/PID/netns/宿主 peer 定位及静态能力边界
---

# Agent 目标定位、公共采集契约与模式选择

## 0. 阅读约定与分册导航

本卷描述当前代码实际执行的行为，不把静态能力字段、早期 Info 或模式名称解释为端到端可用性证明。产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`；当前源码是最终事实依据。本卷没有新增测试执行证据。

- 总体状态、计数和验证边界见[总技术规格](../technical-spec.md)。
- eBPF 的 C ABI、TC、ring 和 Manager 生命周期见[第 05 卷](./05-ebpf-capture-engine.md)。
- nsenter/tcpdump、PCAP 和 libpcap 统计见[第 06 卷](./06-libpcap-capture-engine.md)。
- protobuf、generation coordinator、Stop 和 Controller 重连见[第 07 卷](./07-agent-grpc-and-generation.md)。

## 1. 目的、范围、非目标与边界

### 1.1 目的

公共采集层使两种引擎向同一个 Agent RPC 层产出相同形状的 `Info`、`Packet` 和 `Stats`，同时让策略预检与节点运行时使用同一套请求及模式规则。目标定位层把 Controller 选出的完整容器 ID 转换为 PID、网络命名空间，以及 eBPF 所需的宿主侧 veth peer ifindex。

### 1.2 范围内

1. `CapturePolicySpec` 默认值、Server 持久化前校验和 `capture.Request` 转换。
2. `capture.Engine`、`Request`、`Event`、`HostInfo`、`Capabilities` 和错误类型。
3. `auto`、`ebpf`、`libpcap` 的选择矩阵及 Composite 的严格回退条件。
4. 普通 Running 容器选择、qualified container ID、cgroup 扫描、netns 路径和宿主 peer 发现。
5. hostNetwork 拒绝、前置失败与运行期失败的所有权及清理边界。

### 1.3 非目标和相邻模块

- 不在本卷展开 TC filter 的具体 attach/rollback 算法；它属于第 05 卷。
- 不展开 tcpdump 参数、PCAP 解码和子进程终止；它们属于第 06 卷。
- Agent 不读取 Kubernetes API，也不执行终端用户的 TokenReview/SAR。Policy/Pod 选择和 namespace 授权由 Server 完成。
- 不支持 hostNetwork 目标的按 Pod 隔离，不支持 Windows Agent，不提供任意用户 BPF 字节码或 shell 执行接口。
- `storeRaw` 是 Server 持久化选项，不是抓包引擎的裁剪开关。

## 2. 调用方、被调用方与输入输出

正常调用链如下；括号内是该步 owner。

```text
CapturePolicy API / 直接 Kubernetes 写入
  -> ApplyDefaults + captureconfig 校验             （Server API 或 Controller）
  -> 选择 Pod、普通 Running 容器、Session/generation （Controller）
  -> mTLS GetInfo + Capture                         （Controller AgentClient）
  -> RequestFromProto + ValidateRequest             （Agent RPC）
  -> Composite.SelectMode                           （Agent）
       -> eBPF Engine -> target.Locator -> Manager  （第 05 卷）
       -> libpcap Engine -> target.Locator -> tcpdump（第 06 卷）
  <- capture.Event{Info|Packet|Stats}               （当前 Engine）
  <- CaptureEvent{info|batch|stats}                  （Agent RPC）
```

| 接口 | 输入 | 输出/错误 | 调用方 |
| --- | --- | --- | --- |
| `capture.Engine.Run` | `context.Context`、`Request`、`chan<- Event` | 阻塞运行；返回取消、能力或运行期错误 | Composite；Composite 自身也是 Engine |
| `capture.ValidateRequest` | 内部 Request | 通用配置错误 | RPC 转换、策略预检、eBPF config、Agent client |
| `capture.SelectMode` | Request、Capabilities | 实际首选 Mode 或错误 | Composite；策略预检使用双可用虚拟能力 |
| `target.TargetLocator.FindPID` | qualified container ID | 第一个匹配 PID 或错误 | 两种引擎 |
| `NetworkNamespace` | PID | `<ProcRoot>/<pid>/ns/net` | 两种引擎 |
| `HostInterface` | context、PID | 容器接口名及宿主 `PeerIfIndex` | 仅 eBPF Engine |
| `AgentClient.Capture` | PodIP、Request、可选 Stop registrar | 可信首 Info 和有界包/Stats/错误 channel | Session reconciler，详见第 07 卷 |

`Run` 的实现负责在返回前完成自己拥有的引擎资源清理；RPC 层负责关闭事件 channel 和跨代仲裁。Event 是值加三个指针，不是编译期强制互斥的 Go sum type；首事件的“恰好 Info”由 RPC 层运行时强制。

## 3. 公共数据结构与字段语义

### 3.1 Request 与 Filter

| Go 字段 | 类型 | 当前语义与校验位置 |
| --- | --- | --- |
| `SessionID` | string | 通用层只要求非空；eBPF 另要求可解析的 16 字节 UUID |
| `Generation` | uint64 | 必须非零；Agent coordinator 还要求严格大于该 Session 的 latest |
| `PodUID` | string | 跨 RPC 透传；Agent 通用校验不强制非空 |
| `ContainerID` | string | 通用层要求非空；locator 要求完整 qualified 64-lowercase-hex |
| `Mode` | Mode string | 仅 `auto`、`ebpf`、`libpcap`；裸 RPC 不默认化空字符串 |
| `Interface` | string | 策略空值默认 `any`；eBPF 只兼容 `any` |
| `Filter` | Filter | 五组结构化条件；slice 在策略/RPC 转换时复制 |
| `BPFFilter` | string | 原始 tcpdump BPF 文本；非空即只能 libpcap |
| `SnapLen` | int | 0 表示完整包；否则 64..`math.MaxUint32`；eBPF 还限制到 2048 |
| `MaxPacketsPerSecond` | uint64 | 运行请求必须非零，无最大值上限 |
| `MaxBytesPerSecond` | uint64 | 同上；不是 unlimited 标志 |
| `HostNetwork` | bool | Request 或 Capabilities 任一为 true 都拒绝 |
| `ConfigurationVersion` | string | Controller 写入完整默认化 spec 的 SHA-256；引擎不据此分支 |
| `FallbackReason` | string | 只由 Composite 在内部回退时写入；RPC 请求不接受该字段 |

`Filter` 的字段为 `Protocols`、`SourceCIDRs`、`DestinationCIDRs`、`SourcePorts`、`DestinationPorts`。`PortRange{First,Last}` 在内部使用 `uint16`，表示闭区间。通用语义为：

```text
组内：同一 list 中任意一项匹配即为真（OR）
组间：所有非空维度均须匹配（AND）
空 list：该维度不限制
```

eBPF 对 CIDR 调用 `Masked()` 后保存地址字节；libpcap 把原始 CIDR 文本交给 tcpdump。二者不是任意 cBPF 语法的等价实现，具体解析限制见第 05、06 卷。

### 3.2 Event、Info 与 Packet

| 类型/字段 | 当前含义 |
| --- | --- |
| `Event.Info` | 引擎信息；RPC 要求它是首个且唯一 Info |
| `Event.Packet` | 单个包；RPC 再组成最多 256 包的 PacketBatch |
| `Event.Stats` | 当前引擎的累计快照，不是增量事件 |
| `Info.Mode` | 实际引擎 `ebpf` 或 `libpcap`，不是请求的 `auto` |
| `Info.LinkType` | eBPF 为 1；libpcap 早期 Info 为 0，真实包再带 PCAP link type |
| `Info.HostInterface` | eBPF 为宿主接口名；libpcap 为请求的 interface，`any` 时仍是 `any` |
| `Info.FallbackReason` | auto 前置 CapabilityError 的文本；显式选择时通常为空 |
| `Packet.SessionID/Generation/Sequence` | 完整包身份；sequence 每代从 1 开始，可因丢弃有洞 |
| `Packet.Timestamp` | eBPF 从 mono 转 UTC wall；libpcap 使用 PCAP record timestamp 并转 UTC |
| `Packet.LinkType` | eBPF 固定 Ethernet=1；libpcap 来自 PCAP global header |
| `Packet.Direction` | `unknown`、`ingress`、`egress`；libpcap 当前总为 unknown |
| `Packet.OriginalLength` | 原始线长；不是 `len(Data)` |
| `Packet.Data` | 捕获字节；两种引擎和 proto 转换均复制数据，避免 buffer 别名 |

### 3.3 Stats、HostInfo 与错误类型

`Stats` 恰有七个计数：`Received`、`Sent`、`RateDropped`、`RingBufferDropped`、`QueueDropped`、`PacketRateDropped`、`ByteRateDropped`。

- `Received` 和 `Sent` 是引擎观测点，不是 ClickHouse 确认。`Sent` 只表示成功写入引擎输出 channel。
- `RateDropped` 是总数；packet/byte 两项是其细分，同一包可同时增加两个细分，不能再把三者相加。
- `RingBufferDropped` 在 eBPF 中表示 ring reserve 失败，在 libpcap 中复用为 tcpdump 报告的 kernel drops；二者不是同一个内核对象。
- eBPF 的 `QueueDropped` 可包含其 256 包 subscriber queue；RPC 还会把 transport drop 合并进最终 QueueDropped。

`HostInfo` 包含 `Version`、`Node`、`Kernel`、`Architecture` 和 `BTF/EBPF/Libpcap`。`Capabilities` 只有 `EBPF/Libpcap/HostNetwork`。`CapabilityError{Err}` 保留错误链，Composite 用 `errors.As` 判断能否进行无事件回退；它不是所有 eBPF 错误的通用分类。

## 4. 默认值、策略转换与配置身份

### 4.1 ApplyDefaults 的精确行为

| 字段 | 默认值 | 触发条件及显式值 |
| --- | ---: | --- |
| `captureMode` | `auto` | 仅空字符串被替换 |
| `interface` | `any` | 仅空字符串被替换 |
| `snapLen` | `2048` | 仅 nil 指针被替换；显式 0 保留为完整包 |
| `storeRaw` | `true` | 仅 nil 指针被替换；显式 false 保留 |
| `maxPacketsPerSecond` | `1000` | 0 被视为未设置，因此策略不能用 0 表示无限速率 |
| `maxBytesPerSecond` | `1048576` | 同上，即 1 MiB/s |

`captureconfig.RequestFromPolicySpec` 要求 `SnapLen` 和 `StoreRaw` 指针均已默认化，否则返回 `policy defaults were not applied`。它复制过滤 slice 和端口值，但不填 SessionID、generation、PodUID、ContainerID；这些运行身份由 Controller 补充。

`ConfigurationHash` 对完整、默认化后的 `CapturePolicySpec` 做 JSON marshal 和 SHA-256，输出 64 个小写 hex 字符。省略默认值与显式默认值得到相同 hash；显式 `snapLen=0`、`storeRaw=false` 与默认配置不同。`storeRaw` 虽不下发 Agent，仍参与 hash，所以切换它会推进 capture generation。generation 的持久化和重连公式见第 07 卷。

### 4.2 Server API 与直接 CRD 写入的差别

Server POST/PUT 在持久化前执行以下步骤：严格 JSON、namespace/name 校验、workloadRef 校验、ApplyDefaults、公共请求与模式校验。body 最大 1 MiB，禁止未知字段和多个 JSON object；workloadRef 只允许 Deployment/StatefulSet 且 name 非空，更新时不可变。API 不会仅为校验而 GET 目标工作负载是否存在。

CRD schema 也声明模式枚举、每类 MaxItems=16、速率 minimum=1、snapLen 为 0 或至少 64，以及 workloadRef 不可变 CEL；但它不具备 Server 的全部协议名、CIDR 语法、端口顺序、模式组合和 uint32 上限检查。直接 Kubernetes 写入可能到 Session reconcile 才成为 `Failed/InvalidConfiguration`，不能声称两条入口校验强度相同。

## 5. 校验顺序与模式矩阵

### 5.1 ValidateRequest 的完整规则

按当前代码，通用校验依次执行：

1. SessionID 非空、generation 非零、ContainerID 非空。
2. 包和字节速率均非零。
3. snapLen 为 0，或至少 64 且不大于 uint32 最大值；负数和 1..63 被拒绝。
4. 五类过滤 list **各自**最多 16 项，而不是五类合计 16 项。
5. 源/目的 CIDR 均须通过 `netip.ParsePrefix`；此处不要求文本已经 Masked。
6. 每个内部端口范围要求 `First != 0 && First <= Last`；uint16 类型限制其最大值。
7. 协议大小写不敏感，只接受 `tcp`、`udp`、`icmp`、`icmp6`。

通用层不验证 raw BPF 语法或长度、接口名语法、Session UUID、容器 ID 的 runtime 格式。RPC 的 proto 端口是 uint32，因此转换时还显式拒绝 nil 项、0、大于 65535 和逆序，避免 uint16 截断。Controller 从 Go int 转 proto uint32 前也再次检查 snapLen 范围。

### 5.2 hostNetwork 与模式判定

`SelectMode` 先调用 `ValidateRequest`，再检查 `r.HostNetwork || c.HostNetwork`，然后验证 Mode。hostNetwork 错误为 `hostNetwork Pods are unsupported`；它发生在引擎启动之前，且不能因 auto 或 libpcap 可用而降级为整节点抓包。

以下任一条件构成 `libpcapOnly`：

```text
BPFFilter != ""
OR SnapLen == 0
OR SnapLen > 2048
OR Interface != "any"
```

| 请求与能力 | 结果 |
| --- | --- |
| 显式 ebpf + 任一 libpcapOnly 条件 | `requested options require libpcap` |
| 显式 libpcap，或 auto + libpcapOnly，且 Libpcap=true | 直接选择 libpcap，不先试 eBPF |
| 上述 libpcap 路径但 Libpcap=false | `libpcap is unavailable` |
| 显式 ebpf、选项兼容、EBPF=true | eBPF |
| 显式 ebpf、选项兼容、EBPF=false | `eBPF is unavailable` |
| auto、选项兼容、EBPF=true | 首选 eBPF |
| auto、选项兼容、EBPF=false、Libpcap=true | 直接选择 libpcap |
| auto、选项兼容、两者均 false | `no capture engine is available` |
| 空或未知 mode | `invalid capture mode`，即使同时带 libpcapOnly 选项也不掩盖该错误 |

策略预检以 `{EBPF:true,Libpcap:true}` 调用同一逻辑，只验证配置与模式兼容，不读取节点实时能力。

## 6. Composite 的执行与回退状态机

### 6.1 精确算法

```text
mode = SelectMode(request, capabilities)
若 mode != ebpf：直接运行 libpcap，并返回其结果

否则：
  建立无缓冲 ebpfEvents 和容量 1 的 production 结果 channel
  启动转发 goroutine：
    produced=false
    每收到一个 eBPF event（无论 Info/Packet/Stats）就 produced=true
    将该 event 等待写入对外 out，或随 ctx 取消退出
  同步运行 eBPF Engine
  eBPF 返回后关闭 ebpfEvents，等待转发 goroutine 报告 produced
  仅当全部满足时运行 libpcap：
    request.mode == auto
    produced == false
    ctx.Err() == nil
    errors.As(ebpfError, *CapabilityError)
    capabilities.Libpcap == true
  回退前把 capability.Error() 写入 request.FallbackReason
```

### 6.2 状态与禁止回退分支

```text
未开始 -> 通用校验/hostNetwork/mode gate
兼容 auto -> eBPF 运行
  |-- 无事件 + CapabilityError + libpcap 可用 + ctx 活跃 -> libpcap（记录原因）
  |-- 普通错误 -----------------------------------------> 原错误，无回退
  |-- 已产生任一事件后错误 ------------------------------> 原错误，无回退
  |-- ctx 已取消 ----------------------------------------> 原错误，无回退
  `-- 显式 ebpf 或 libpcap 不可用 ------------------------> 原错误，无回退
```

“任何事件”包括早期 Info 和 Stats，不只是 Packet。运行期 ring、clock、detach 等错误不会在同代启动第二引擎，避免重复流。回退后仅由 libpcap 发自己的 Info；Composite 不合成一条额外 Info。

回退判断使用 `errors.As` 搜索**整个错误链**。因此若初始 setup 的 CapabilityError 与 deferred cleanup 错误被 join，只要尚未产生事件且其他条件满足，错误链仍符合回退判定；sticky Manager terminal 状态则由 eBPF Manager 自己保留并影响后续 eBPF 请求。不能把“含 cleanup 错误”误写成 Composite 的额外禁止条件。

## 7. 容器、PID、netns 与宿主 peer 发现

### 7.1 Controller 的普通容器选择

Controller 在 `pod.Status.ContainerStatuses` 的既有顺序中，选择第一个 `State.Running != nil` 且 `ContainerID != ""` 的项。它不使用 initContainerStatuses，也不因另一个容器更新而任意切换当前代。没有合格项时错误为 `no Running target container`，外层 Reconcile 进入 Pending/NoRunningContainer。

在构造请求前，Controller 还拒绝 hostNetwork，并在双方 UID 均非空时检查 Session PodUID 与当前 Pod UID 一致。SessionID、generation、PodUID、container ID 和 configurationVersion 随后写入 Request；StoreRaw 不写入。

### 7.2 qualified container ID 到 PID

`Locator.FindPID` 只接受正则：

```text
^[a-z0-9-]+://[a-f0-9]{64}$
```

runtime 名至少一个字符，只允许小写字母、数字、连字符；ID 必须恰好 64 位小写 hex。短 ID、大写 ID、多余斜杠、前后附加字符均不匹配。

定位算法为：

1. 读取 `ProcRoot`（生产默认 `/proc`）目录；根目录读取失败直接返回。
2. 按 `os.ReadDir` 顺序遍历数字目录，非数字/非目录跳过。
3. 读取每个 `<pid>/cgroup`；单个 PID 读取失败只跳过该 PID。
4. 每行按 `/` 分段，去掉组件末尾的 `.scope`。
5. 完整组件匹配裸 ID，或 `containerd-`、`cri-containerd-`、`crio-`、`docker-` 前缀加 ID。
6. 返回第一个匹配 PID；多个匹配不报歧义，扫描不接收 context。

找不到时错误包含 64 位裸 ID：`container <id> not found`。`NetworkNamespace(pid)` 不验证 namespace 是否存在，只构造 `<ProcRoot>/<pid>/ns/net`。

### 7.3 eBPF 宿主接口发现

eBPF Engine 调用：

```text
nsenter -t <pid> -n ip -o link show
```

该命令通过逐项 argv 执行，不经过 shell。Locator 逐行解析形如 `3: eth1@if17: ...` 的输出，正则提取容器接口名 `eth1` 与 peer ifindex `17`。无 peer 的项和名称为 `lo` 的项被跳过，选择第一个其他有效 peer；全部无效时返回 `no host interface with a peer for PID <pid>`。

Engine 只把 `PeerIfIndex` 交给 eBPF Manager；Manager 再用 `net.InterfaceByIndex` 解析宿主接口名用于 Info 和 TC。`HostInterface.Name` 本身不是 Manager 的 map key。多接口 Pod 不生成多接口采集集合，只使用上述第一个有效 peer。

### 7.4 libpcap 的定位差异与诊断上限

libpcap 不调用 `HostInterface`，而是将 `NetworkNamespace(pid)` 形成的路径传给 `nsenter --net=... tcpdump`。因此其 Info.HostInterface 是请求的接口，不是宿主 veth。两种目标相关外部命令的 stderr 均最多保留 64 KiB；错误保留原命令错误并附 trim 后诊断，截断本身不另加标记。

## 8. GetInfo 的静态能力与明确边界

Agent 启动时一次性构造 HostInfo：

| 字段 | 实际来源 | 不能证明的事项 |
| --- | --- | --- |
| `version` | 链接进二进制的 `buildinfo.Version` | 不由 `KUBECAP_VERSION` 环境重标 |
| `node` | `NODE_NAME` | 不替代 Controller 的同节点选择 |
| `kernel` | `uname -r` 输出 trim；命令错误被忽略，可为空 | 不等于内核支持矩阵通过 |
| `architecture` | `runtime.GOARCH` | 不证明对应 ELF 在当前内核加载成功 |
| `btf` | `/sys/kernel/btf/vmlinux` 可 `os.Stat` | 不检查内容、CO-RE relocation 或权限 |
| `ebpf` | 当前直接等于上述 BTF 布尔值 | 不检查 memlock、verifier、ringbuf、TC、seccomp、capabilities |
| `libpcap` | `tcpdump`、`nsenter`、`ip` 三者 `LookPath` 均成功 | 不证明目标 netns、接口、BPF 或 tcpdump 可运行 |

因此 `EBPF=true` 只是允许 auto 先尝试 eBPF 的静态提示。真正的对象加载和 TC 失败在懒加载 Manager 时出现；无事件 CapabilityError 可触发 auto 回退。显式 ebpf 不静默回退。libpcap 的 Info 更早，甚至先于 FindPID 和 `cmd.Start`，所以 Running 同样不是 tcpdump readiness。版本协商与状态映射见第 07 卷。

## 9. 错误、重试和清理所有权

| 场景 | 错误/状态 | 清理 owner 与后续行为 |
| --- | --- | --- |
| 通用请求、过滤、mode 非法 | Agent Capture `InvalidArgument` | 引擎未启动；Controller 可写 Failed/InvalidConfiguration |
| hostNetwork | 模式选择拒绝；Session Failed/HostNetworkUnsupported | 无引擎资源；不因重试改变支持性，配置 hash 改变才可解除同类终态锁 |
| 显式引擎不可用或双引擎均不可用 | 模式选择普通错误，RPC 最终 Internal | 未启动引擎；由 Controller 决定重连/配置错误 |
| eBPF FindPID、HostInterface、Manager 初始加载失败 | 无事件 CapabilityError | eBPF 已创建的局部对象按其实现回收；auto 可回退 |
| eBPF predecessor cleanup、ring/clock/detach terminal | 普通运行期错误或 sticky terminal | Manager 负责 TC/map/reader；同代不启动第二引擎 |
| 不同 Session 争用同一 eBPF host ifindex | CapabilityError | 新注册失败，不更新 map/TC；既有 Session 保持 owner |
| libpcap FindPID、Start、BPF/接口失败 | 可能已发早期 Info，之后流错误 | libpcap 回收已启动子进程；Controller 进入 Degraded/reconnect |
| Capture 已发出但首 Info 不可信 | Controller  conservatively 标记 unknown | 先独立 StopCapture 等远端 release，再本地 cancel/close |
| 新 generation 替换 | Agent coordinator 与引擎双层串行 | 旧 handler、engine、ingestion 完成后才启动 successor |

引擎错误和清理错误可通过 `errors.Join` 同时存在；不能用一次成功 Stop 或后续 Running 抹掉真实终止错误。普通 Info 后 clean EOF 当前只触发 `AgentStreamEnded` 和无回填重连，并不因 EOF 本身置 `transportLossUnknown`，详见第 07 卷的限制。

## 10. 配置、固定常量和安全边界

| 项 | 当前值/可配置性 |
| --- | --- |
| Agent listen | 仅 `--listen`，默认 `:9443`；无同名环境覆盖 |
| `TLS_DIR` | 默认 `/etc/kubecap/tls`，环境可改 |
| `PROC_ROOT` | 默认 `/proc`，环境可改；Chart 未显式设置 |
| `NODE_NAME` | Chart 从 `spec.nodeName` 注入 |
| BTF 路径 | 固定 `/sys/kernel/btf/vmlinux`，不可配置 |
| 工具路径 | 通过 PATH 做 LookPath/exec；没有独立 tcpdump/nsenter/ip 路径配置 |
| 结构化 list | 每类固定最多 16 项 |
| 默认 snap/rates | 2048、1000 packet/s、1048576 byte/s；来自 Policy defaults |
| target 命令 stderr | 固定 64 KiB |
| Agent 平台 | Linux only；非 Linux eBPF 返回含 GOOS 的 CapabilityError |

安全上，locator 和 libpcap 均使用 argv，不提供 shell 通道；raw BPF 仍是有权限边界内的敏感抓包配置，语法由 tcpdump 解释。Agent 只验证共享的固定 URI Server client credential，不将终端用户、namespace、Policy 与 PodUID/container ID 做授权关联。Server 是唯一策略执行点；该 credential 泄露可让调用者在 Agent 主机权限范围内跨目标 namespace 采集。

## 11. 端到端示例

### 11.1 auto 的无事件能力回退

以下顺序符合真实接口；`S/G` 分别为 Session UUID 和 generation。

```text
Controller                  Agent RPC              Composite/eBPF             libpcap
    |  GetInfo                  |                       |                         |
    |------------------------>| 静态 BTF/工具能力        |                         |
    |  Capture(S,G,auto,any)    |                       |                         |
    |------------------------>| 校验 deadline/request    |                         |
    |                           | 选择 eBPF              |                         |
    |                           |---------------------->| FindPID/加载/attach       |
    |                           |                       |-- CapabilityError，无事件 |
    |                           | 记录 fallbackReason    |                         |
    |                           |------------------------------------------------>|
    |                           |                       |          Run(S,G,同一请求)|
    |  Info(libpcap,0,any,原因) |<------------------------------------------------|
    |<--------------------------|                       |                         |
    |  Session Running，实际 mode=libpcap               |                         |
    |                           |                       |          Packet/Stats -->|
```

若 eBPF 已发 Info 后才失败，则不进入最右侧 libpcap 分支。若请求是显式 ebpf，即使错误类型相同也不回退。

### 11.2 libpcapOnly 与 hostNetwork 对照

- `auto + snapLen=0`：直接选择 libpcap，不产生一次注定失败的 eBPF 尝试；snapLen 0 原样传给 tcpdump 表示完整包。
- `ebpf + bpfFilter="tcp"`：Server 策略 API 在持久化前返回 400；裸 Agent 请求在引擎启动前失败。
- 任一模式 + hostNetwork=true：直接拒绝，Session 为 Failed/HostNetworkUnsupported；不会把 interface=any 解释为节点级授权。

## 12. 测试与证据边界

| 层级 | 文件与代表性场景 | 当前可说明内容 |
| --- | --- | --- |
| unit | `api/kubecap/v1alpha1/defaults_test.go` | 默认值及显式 snapLen=0/storeRaw=false 保留 |
| unit | `internal/capture/mode_test.go` | 三模式、auto 首选/直接回退、显式冲突、非法 mode、hostNetwork |
| unit | `internal/captureconfig`、`internal/serverapi/policy_validation_test.go` | 默认化前提、POST/PUT 写前拒绝非法 CIDR/协议/16 项/端口/mode/uint32 溢出 |
| unit | `internal/agent/composite_test.go` | 无事件 CapabilityError 回退；任一事件、取消、显式模式、普通错误和无 libpcap 均不回退 |
| unit | `internal/agent/target/locator_test.go`、`netlink_parse_test.go` | 完整 ID、systemd 前缀、非部分匹配、非法 ID、netns、首个非 lo peer、命令错误和 64 KiB stderr |
| unit | `internal/controller/conversion_test.go` | 默认化、配置 hash、首个 Running 普通容器、hostNetwork/UID 拒绝 |
| Linux 集成 | `internal/agent/ebpf/capture_integration_test.go` | build tag 是 `linux`，另需 `KUBECAP_EBPF_TEST=1` 和特权 Linux；不是默认 unit 证据 |
| Kind | `tests/e2e/rollout_test.go` | 显式 eBPF、强制 libpcap、真实 auto fallback、显式 ebpf+BPF 400、hostNetwork Failed |
| CI | GitHub Actions run `46926038596`，提交 `3d9b72e` | 按共同证据基线四个 job SUCCESS；默认 unit/race/vet 与 Kind functional/security，不等于内核矩阵 |
| 性能 | 独立 Kind 最终 acceptance | 10 个显式 eBPF Session，最终 live/ClickHouse accepted delta 均为 8,911,340；不是 libpcap 性能矩阵证据 |

**NOT VERIFIED**：Linux 5.8/5.15/6.1/6.6 × amd64/arm64 八行全部未验证；cgroup v1、其他 runtime 命名变体、多 PID 歧义、多接口选择及完整跨引擎过滤等价矩阵没有完整执行证据。CI 不运行 30 分钟 acceptance 或 overload；最终性能来自独立 Kind 运行。Wireshark、真实 uninstall 和真实 CA rotation 也不由本卷测试覆盖。

## 13. 已知限制与后续修正

1. **CIDR family 正确性缺口**：eBPF map 配置没有保存地址族，`/0` 和若干短前缀可能跨 IPv4/IPv6 误匹配。后续必须在 ABI/C 比较中保存并校验 family，并增加 `/0` 与同字节跨族回归；详见第 05 卷。
2. **静态能力过弱**：GetInfo 的 EBPF 仅表示 BTF 文件存在，libpcap 仅表示三个二进制存在。若需要更强 readiness，必须增加真实加载/启动探测及错误协议，不能重新解释现有布尔值。
3. **早期 libpcap Info**：Info 在 FindPID、cmd.Start 和 PCAP global header 之前，linkType=0。若要求 Running 表示 tcpdump ready，后续必须移动 Info 边界并更新 Controller/回归测试。
4. **目标定位覆盖有限**：FindPID 返回第一个匹配 PID，不报歧义；扫描无 context，只识别上述完整 ID 和已知前缀。cgroup v1 与更多 runtime fixture 仍需补充验证。
5. **过滤并非跨引擎完全等价**：eBPF 的 VLAN、IPv4 分片、IPv6 扩展头解析有限；libpcap 依赖 tcpdump 自身语义。不能把结构化过滤器宣称为任意 cBPF 兼容层。
6. **无断流回填**：回退只发生在无事件前；运行期失败后的新 generation 不重放旧 gRPC 流，也不补抓断连窗口。

## 14. 源码索引

- 公共类型、校验和限速：`internal/capture/types.go`、`mode.go`、`ratelimit.go`。
- 策略默认与转换：`api/kubecap/v1alpha1/defaults.go`、`capturepolicy_types.go`、`validation.go`、`internal/captureconfig/validation.go`。
- Server 写前校验：`internal/serverapi/policy_handlers.go`、`policy_validation_test.go`。
- Controller 请求与配置身份：`internal/controller/conversion.go`、`session_controller.go`。
- Composite：`internal/agent/composite.go`、`composite_test.go`。
- 目标定位：`internal/agent/target/locator.go`、`netlink_parse.go` 及对应测试。
- 静态能力和进程配置：`cmd/kubecap-agent/main.go`、`internal/buildinfo/version.go`、`build/Dockerfile.agent`。
- 相邻实现：[eBPF 引擎](./05-ebpf-capture-engine.md)、[libpcap 引擎](./06-libpcap-capture-engine.md)、[Agent gRPC 与 generation](./07-agent-grpc-and-generation.md)。
