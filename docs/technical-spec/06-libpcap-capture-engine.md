---
title: nsenter/tcpdump libpcap 采集引擎
date: 2026-12-03
status: 当前实现（as-built）
scope: libpcap 回退路径的 argv/no-shell、BPF 组合、早期 Info、PCAP 读取、Go token bucket、Stats、kernel drops、子进程取消与错误优先级
---

# nsenter/tcpdump libpcap 采集引擎

## 0. 范围与导航

本卷描述名为 `libpcap` 的实际实现：Agent 不通过 CGO 调用 libpcap API，而是在目标 netns 中执行 tcpdump，从其 stdout 读取 streaming classic PCAP。产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`；本卷未新增执行证据。

- 公共 Request/Event、默认化和模式回退见[第 04 卷](./04-agent-target-and-mode.md)。
- eBPF 的内核过滤和 Stats 对照见[第 05 卷](./05-ebpf-capture-engine.md)。
- Agent RPC 的首 Info、batching、drain 和 unknown delivery 见[第 07 卷](./07-agent-grpc-and-generation.md)。
- 系统级查询、raw 权限和验证边界见[总技术规格](../technical-spec.md)；Kind 环境见[tests/e2e/README.md](../../tests/e2e/README.md)。

## 1. 目的、非目标和边界

### 1.1 目的

libpcap 路径支持 eBPF 不接受的 raw BPF、完整包 snapLen=0、大于 2048 的 snapLen 和非 any 接口，并作为 `auto` 在 eBPF 无事件 CapabilityError 后的回退引擎。它复用公共 Packet/Stats，但不模拟 eBPF 的方向、TC 或 ring 语义。

### 1.2 非目标

- 不支持 hostNetwork 目标；这不是整节点 tcpdump 通道。
- 不经过 shell，不执行调用方提供的命令、脚本或任意可执行文件路径。
- 不提供独立的 tcpdump readiness RPC、pcapng 输出、SLL2 解码、跨代 backfill 或无损保证。
- 不把 tcpdump 的 `packets dropped by kernel` 等同于 eBPF ring reserve；只是复用 Stats 字段。
- Agent 不做协议解析和 payload 脱敏；这些职责在 Server ingestion/API。

### 1.3 依赖、调用方与资源所有权

| 依赖/接口 | 当前用途 |
| --- | --- |
| `target.TargetLocator` | FindPID、NetworkNamespace；本引擎不调用 HostInterface |
| `os/exec.CommandContext` | 逐项 argv 启动 nsenter，context 取消时终止命令 |
| `tcpdump` | 编译 BPF、抓包并写 PCAP stdout，向 stderr 报告诊断和 kernel drops |
| `nsenter` | 通过 `/proc/<pid>/ns/net` 进入目标 netns |
| `gopacket/pcapgo` | 读取 PCAP global header 和 packet records |
| `capture.RateLimiter` | 在用户态执行包/字节双 bucket |
| `capture.Engine.Run` | 被 Composite 调用；输出 Info、Packet、Stats，返回终止错误 |

Engine 拥有启动后的 stdout pipe、stderr buffer、stats ticker/worker、取消 watcher 和子进程 Wait。RPC 层拥有引擎事件 channel、首 Info 协议、PacketBatch 和终止 drain；Controller 拥有后续 ingestion 与重连。

### 1.4 输入与输出

| 方向 | 当前数据 |
| --- | --- |
| 输入 | 公共 `capture.Request`、取消 context、引擎事件 channel，以及 ProcRoot 下可定位的容器 ID |
| 子进程输入 | 固定 nsenter/tcpdump argv、可选合取 BPF、目标 netns 路径 |
| 子进程输出 | stdout 上 streaming classic PCAP；stderr 上最多保留 64 KiB 的诊断/kernel drop 文本 |
| Go 输出 | 早期 Info、方向 unknown 且带 PCAP link type 的 Packet、累计 Stats、终止错误 |
| 不输出 | 可信 tcpdump readiness、eBPF 方向、跨代 backfill、ClickHouse 确认或脱敏后的应用数据 |

## 2. nsenter/tcpdump argv 与 no-shell 合同

### 2.1 实际命令形状

```text
nsenter --net=<ProcRoot>/<pid>/ns/net tcpdump \
  -U --immediate-mode -i <interface> \
  [-y LINUX_SLL] \
  -s <snapLen> -w - -- [combined BPF]
```

代码实际调用为 `exec.CommandContext(ctx,"nsenter",args...)`；整个 combined BPF 是**一个 argv 元素**，不是拼接的 shell 命令。`--` 位于 BPF 前，避免过滤器文本被当成 tcpdump 选项。没有 `sh -c`、shell 展开、管道字符串或重定向解析。

| 参数 | 当前含义 |
| --- | --- |
| `--net=<path>` | 目标容器的 netns 路径；路径来自 ProcRoot 和 FindPID 结果 |
| `tcpdump` | 固定程序名，由 PATH 解析 |
| `-U` | packet-buffered 输出关闭，及时写 PCAP |
| `--immediate-mode` | 请求立即模式 |
| `-i <interface>` | 请求接口原样传递；公共校验不限制接口名语法 |
| `-y LINUX_SLL` | 仅 interface=any 时强制 cooked v1 |
| `-s <decimal>` | snapLen 原样转十进制；0 表示完整包 |
| `-w -` | 将 classic PCAP 写 stdout |
| `-- [filter]` | 可选 raw/structured 组合过滤器 |

`any` 强制 `LINUX_SLL`，是因为当前 gopacket v1 的 LinkType 为 uint8 且没有 SLL2 decoder；不能允许 SLL2=276 被截断。非 any 接口不添加 `-y`，实际 link type 由 PCAP header 决定。

raw BPF 不在 Agent 侧预编译，也没有独立长度上限。no-shell 防止 shell 注入，但不意味着任意 BPF 都合法或低成本；语法、接口和权限错误最终由 tcpdump 子进程返回。

### 2.2 raw 与结构化 BPF 的合取

结构化表达式固定按以下组顺序生成，每组内部 OR，组间 AND：

1. protocols：协议名转小写，例如 `(tcp or udp)`。
2. source CIDRs：例如 `((src net 10.0.0.0/8) or (src net 2001:db8::/32))`。
3. destination CIDRs：`dst net <原始文本>`。
4. source ports：单值用 `src port N`，范围用 `src portrange FIRST-LAST`。
5. destination ports：同理使用 `dst`。

`CombineFilters(raw,structured)` 的真实规则为：

```text
两者非空： "(" + raw + ") and (" + structured + ")"
仅 raw：   raw 原文
仅 structured：structured 原文
两者为空： 不追加过滤器 argv
```

例如 raw=`tcp dst port 443` 且结构化 protocols=`udp` 时，最终表达式是 `(tcp dst port 443) and ((udp))`，不会覆盖或忽略任一方。CIDR 保留用户原文，不使用 eBPF 的 `Masked()` 结果；因此跨引擎语义不能仅凭公共 Filter 字段推断为逐包一致。

## 3. 启动顺序、早期 Info 与 readiness 边界

### 3.1 当前实际顺序

```text
Run 开始
  -> 阻塞发送 Info（或随 ctx 取消）
       mode=libpcap
       linkType=0（Go 零值）
       hostInterface=req.Interface（any 时就是 any）
       fallbackReason=req.FallbackReason
  -> FindPID(req.ContainerID)
  -> NetworkNamespace(pid)，构造 argv/BPF
  -> StdoutPipe，安装 64 KiB stderr writer
  -> cmd.Start()
  -> 创建 limiter、Stats mutex/ticker/worker 和取消 watcher
  -> pcapgo.NewReader 读取 global header
  -> 逐包 ReadPacketData / 限速 / 发送
```

首 Info 明确早于 FindPID、cmd.Start 和 PCAP global header。FindPID、StdoutPipe 或 Start 失败时，调用方可能已经收到 Info；Stats worker 尚未创建，因此这些早期失败没有本引擎的 final Stats defer。

Info 在此只表示“引擎已进入 RPC 生产协议”，不证明：

- 容器 ID 已定位；
- nsenter/tcpdump 已启动；
- 接口有效；
- BPF 已编译；
- PCAP global header 已到；
- 抓包已经 ready。

Controller 收到可信首 Info 后会先把 Session 标为 Running；后续定位/启动/BPF 错误作为流错误进入 Degraded/reconnect。相反，eBPF Info 在 map Update 和两侧 TC attach 成功后才发送。

### 3.2 超时和取消边界

PCAP global header 没有独立 readiness timeout。运行期间依赖 Capture stream context、Controller Stop 或进程 shutdown 驱动取消。FindPID 自身不接收 context；HostInfo 的 libpcap 布尔值也只说明 tcpdump/nsenter/ip 三个二进制存在，不能消除这一启动窗口。

`StdoutPipe`/`Start` 之前的失败没有子进程可回收。Start 成功后，所有退出路径都执行 `cmd.Wait()`；stats finalizer 和取消 watcher 也随 Run 返回完成。

## 4. streaming PCAP 读取与 Packet 转换

### 4.1 ReadPCAP 算法

`pcapgo.NewReader(r)` 先解 global header。之后每个 record 执行：

```text
data,captureInfo,err = reader.ReadPacketData()
若 err == io.EOF：ReadPCAP 返回 nil
若其他 err：返回该错误
sequence += 1                         // 在限速前分配
Packet{
  SessionID      = 请求 Session
  Generation     = 请求 generation
  Sequence       = sequence
  Timestamp      = captureInfo.Timestamp.UTC()
  LinkType       = uint16(reader.LinkType())
  Direction      = unknown
  OriginalLength = uint32(captureInfo.Length)
  Data           = 深拷贝 data
}
调用 emit(packet)；emit 错误原样返回
```

方向无法从该 PCAP record 推出，所以 libpcap 总为 unknown。`OriginalLength` 取 CaptureInfo.Length，而不是 CaptureLength 或 `len(data)`；Data 的实际长度才是捕获长度。时间戳来自 PCAP，不用 Agent 收到包的当前时间替换。

PCAP link type 每包来自同一 global header。初始 Info.linkType=0 不能用于判断后续包格式；真实包才带该值。Controller 对 Packet.linkType 大于 uint16 有协议拒绝，RPC proto 转换和底层支持的 Ethernet/SLL 解码另见第 07 卷与总规格。

### 4.2 EOF 与长期运行语义

`ReadPCAP` 把普通 EOF 转为 nil，便于作为有限流读取函数复用。但 `Engine.Run` 是持续抓包：若 tcpdump 自主正常退出且没有更高优先级错误，Run 最终返回 `unexpected tcpdump exit`，不会把 Session 作为正常 Completed。

emitter 的错误经 ReadPCAP 返回后进入清理；普通 PCAP 截断可产生 `io.ErrUnexpectedEOF`。这两种路径均不能被误写为静默成功。

## 5. Go 双 token bucket

### 5.1 观测点和决策

Engine 对每个已解码 PCAP 包调用 `limiter.Allow(now(),uint64(packet.OriginalLength))`。`now` 默认是 `time.Now`，测试可注入；不是 PCAP timestamp。字节成本是原始线长，与 snap 后 Data 长度无关。

```text
decision = Allow(now,OriginalLength)
在 statsMu 下 Received += 1          // 所有已解码包，包括随后限速丢弃
若拒绝：
  RateDropped += 1
  PacketLimited 时 PacketRateDropped += 1
  ByteLimited 时 ByteRateDropped += 1
  不向 out 发 Packet
若允许：
  阻塞写 out 或等待 ctx 取消
  仅写成功后 Sent += 1
```

sequence 在 Allow 前分配，因此限速丢弃会留下序号洞。Received 不包含 PCAP global header 前或解码失败的字节流，Sent 也不是 Controller 已收到或 ClickHouse 已写入。

### 5.2 初始满桶、小数和受检饱和

两个桶的容量分别是每秒包速率 `Rp` 和字节速率 `Rb`，初始 token 就等于 Rp/Rb。首次调用只初始化 last；之后仅当 `now.After(last)` 才 refill 并推进 last。时钟倒退时不 refill，也不回拨 last。

令 `D=1e9`、`e=elapsed ns`，对每桶分别计算：

```text
若 rate==0：该内部实现返回 tokens=0/fraction=0
            （正常请求已在公共校验中拒绝 0 rate）
若 e>=D：tokens=rate，remainder=0
否则：
  tokens = min(tokens,rate)
  hi,lo = bits.Mul64(e,rate)
  若 hi>=D：直接填满，证明 quotient 已超过 uint64
  whole,fractional = bits.Div64(hi,lo,D)
  fractional += 旧 remainder
  若 fractional>=D：whole++，fractional-=D
  若 whole>=rate-tokens：填满并清 remainder
  否则 tokens+=whole，保留 fractional remainder
```

只有包 token>0 且字节 token>=OriginalLength 才同时扣减；失败不扣任何桶。PacketLimited 只在包 rate 非零且 token=0 时置位，ByteLimited 只在 byte rate 非零且 token 不足时置位。同一包可同时置两个细分。

`RateLimiter` 不是并发安全类型；当前只有 ReadPCAP 的包读取 goroutine 调用它。Stats worker 通过另一个 `statsMu` 读取计数，不与 limiter 内部字段共享锁。

## 6. 周期 Stats、终止 Stats 与并发所有权

### 6.1 数据竞争边界

`stats` 由 ReadPCAP 回调、Stats ticker goroutine、Wait 后 kernel-drop 解析和 finalizer 共同访问，所有读写都经 `statsMu`。`snapshotStats` 返回值副本，向 channel 发送的是该副本指针。

默认 `statsInterval=5s`；测试可缩短，非正值在 Run 内回退 5 秒。ticker 在成功 Start 后创建，Stats worker 监听 ticker 和 `statsStop`。

### 6.2 周期快照可以省略

每 5 秒取得累计 Stats 后，使用非阻塞发送：

```text
select:
  out <- Stats       // 消费者立即可接收才发送
  <-statsStop        // 正在终止则退出
  default            // 省略这一快照
```

省略不增加任何 drop 计数，也不排队补发该旧快照；下一周期发送的是新的累计值，所以计数不会因遗漏快照而从最终累计值中丢失。该设计避免慢 RPC 消费者阻塞 tcpdump 清理，但不能宣称每 5 秒线上必有一条 Stats。

### 6.3 终止快照

Run 的 deferred finalizer 顺序为：

1. Stop ticker，关闭 statsStop，等待 Stats worker 退出。
2. 读取最新累计 Stats。
3. 用 `context.WithoutCancel(ctx)` 加 10 秒 timeout 调用 emitEvent。
4. 忽略该终止写错误，让 Run 的原始取消/读/Wait 错误保持优先。

这与 eBPF 不同：libpcap 的 final Stats 写错误被 Engine 忽略，不 join 到返回错误。RPC finish 仍会 drain、保存最后 Stats、合并 transportDropped 并计算 unknown delivery；因此“引擎忽略 final write error”不等于 RPC 把未交付报告为零损失。

## 7. tcpdump kernel drops、取消与错误优先级

### 7.1 kernel drop 解析

`cmd.Wait()` 后，Engine 对有界 stderr 应用多行正则：

```text
(?m)([0-9]+) packets dropped by (?:the )?kernel
```

即接受 `N packets dropped by kernel` 和 `N packets dropped by the kernel`。只取**第一处匹配**；N 能解析为 uint64 且大于 0 时，执行 `Stats.RingBufferDropped += N`。首个匹配为 0 或解析失败不会继续寻找后续匹配。终止 Stats 在 Wait/解析后生成，因此可包含该计数。

字段名虽为 RingBufferDropped，这里的来源是 tcpdump 自己报告的 kernel drops，不是 eBPF ringbuf。该值通常只能在进程退出后进入最终快照，运行中的周期 Stats 不主动解析新 stderr。

### 7.2 取消和读取错误清理

Start 成功后：

- `exec.CommandContext` 负责在 ctx 结束时终止命令。
- 独立 watcher 在 ctx.Done 时关闭 stdout，以解除 PCAP 读取阻塞；正常 readerDone 先关闭时 watcher 退出。
- ReadPCAP 返回后关闭 readerDone、关闭 stdout。
- 若 readErr 非 nil 且 ctx 仍活跃，尝试 `cmd.Process.Kill()`；Kill 成功记为 cleanupKill。
- 无论取消、读错误或正常 EOF，均调用 Wait 回收子进程。

当前没有设置独立 process group，也没有单独遍历孙进程；实际保证是 CommandContext 终止所启动命令、关闭 stdout 并 Wait，不应扩展为任意进程树的通用清理承诺。

### 7.3 返回错误的优先级

按当前代码：

1. **ctx 已取消**：返回 `ctx.Err()`，优先于 read/wait 结果。
2. **为读错误而成功 Kill，且 Wait 确认 SIGKILL**：返回 `read tcpdump PCAP: <原 readErr>`，保留如 `io.ErrUnexpectedEOF` 的错误链。
3. **其他 waitErr 非 nil**：返回 `tcpdump: <waitErr>`；有 stderr 时附 trim 后诊断，并保留 `*exec.ExitError` 链。
4. **非 EOF readErr**：返回 `read tcpdump PCAP: <readErr>`。
5. **其余正常退出**：返回 `unexpected tcpdump exit`。

FindPID、StdoutPipe、Start 的错误分别包装为 `find capture target`、`create tcpdump stdout pipe`、`start tcpdump`；这些发生在早期 Info 后，但 Start 前没有 Stats finalizer。

## 8. 资源预算、配置和错误映射

| 项 | 当前值/可配置性 |
| --- | --- |
| 周期 Stats | 固定生产默认 5 秒；没有 Agent env 配置 |
| 终止 Stats 写预算 | 固定 10 秒，独立于已取消 ctx |
| stderr | 固定 64 KiB；继续消费并丢弃超出部分，Writer 仍报告原始 len |
| snapLen | 公共规则为 0 或 64..MaxUint32；原样传 tcpdump |
| 包/字节速率 | 正常请求必须非零；无最大值上限 |
| 过滤器数量 | 每类结构化 list 最多 16；raw BPF 无独立 Agent 长度上限 |
| ProcRoot | `PROC_ROOT`，默认 `/proc` |
| 工具 | 固定命令名 nsenter/tcpdump；静态能力还要求 ip，可由 PATH 解析 |
| 引擎事件 channel | RPC 侧容量 256；不是 libpcap 内部 PCAP buffer 的大小 |
| 包序号/方向 | 每代从 1；方向 unknown |
| 清理 owner | Start 后 Engine 必须 Wait；进程级 libpcap 没有独立 Close 方法 |

Agent 进程收到 SIGINT/SIGTERM 时启动 gRPC `GracefulStop`；它停止接受新工作并等待 active Capture RPC，**不会主动取消 Capture context**。若活跃 Capture 使共享 10 秒进程预算耗尽，随后 `server.Stop()` 强制取消 in-flight RPC，stream cancellation、stdout close 和 `Wait` 才驱动上述 libpcap 子进程清理。共享 eBPF `Engine.Close` 在此后只获得剩余公共预算，可能立即报告超时。libpcap 没有额外独立进程级 Close 或关闭超时，Engine 的 Wait 依赖命令终止和 stdout 解除阻塞。

常见错误经 Agent RPC 最终映射为 Internal；公共请求格式错误在引擎启动前为 InvalidArgument。hostNetwork 在模式选择时拒绝。auto 只有 eBPF 无事件 CapabilityError 且 libpcap 可用时才进入本引擎；本引擎已经发早期 Info 后的失败不会再触发另一次模式回退。

## 9. 端到端示例：auto 回退到完整包 libpcap

假设 Request 为 `auto`、`interface=any`、`snapLen=0`、raw BPF=`tcp dst port 443`：

```text
Composite.SelectMode
  -> snapLen=0 和 raw BPF 均属 libpcapOnly
  -> 不尝试 eBPF，直接调用 libpcap

libpcap
  -> Info{mode:libpcap,linkType:0,hostInterface:any,fallbackReason:""}
  -> FindPID(containerd://<64-hex>) = 4242
  -> argv = nsenter
       --net=/proc/4242/ns/net tcpdump -U --immediate-mode
       -i any -y LINUX_SLL -s 0 -w - -- tcp dst port 443
  -> 读取 PCAP global header，实际 Packet.LinkType=113
  -> 包 1 分配 sequence=1，按 OriginalLength 扣字节 token
  -> 成功写引擎 out 后 Sent=1
  -> Agent RPC 组成 PacketBatch，Controller 验证 S/G/sequence 后 ingestion
```

若该请求不是 libpcapOnly，而是 eBPF 在无事件时因 BTF/加载/TC CapabilityError 失败，Composite 会把该错误文本放入 FallbackReason，再执行同一 libpcap 流程；Info 中才出现非空原因。两种情形的实际采集行为相同，但回退来源不同。

## 10. 可观测性、安全和敏感数据边界

- Stats 是累计快照；周期快照可省略，最终快照也可能因消费者/取消无法交付。RPC 的最终 drain 是另一个必须保留的核算层。
- Received/Sent/RateDropped 与 eBPF 同名但观测点不同；RingBufferDropped 在两条路径来源不同。不能直接用 Received-Sent 推导全网卡丢包。
- Agent packet metric 只在 Controller 实际写 packets channel 后增加；Stats delta 在 Controller 侧计算。声明的 `kubecap_tcpdump_exits_total` 当前没有生产调用，缺失序列不表示没有 tcpdump 退出。
- stderr 诊断会随错误文本向 Controller 传播，并可能包含 tcpdump 对接口/BPF 的描述；64 KiB 上限限制内存，但不是内容脱敏器。
- PCAP Data 可含完整业务 payload。Agent 不脱敏，Server 必须维持 viewtraffic/viewpayload、raw TTL 和导出授权边界。
- raw BPF 通过单一 argv 和 `--` 传递，不经 shell；但调用授权、表达式复杂度和 tcpdump 资源消耗仍需作为同一安全边界审查。

## 11. 测试、Kind、CI 与性能覆盖

### 11.1 unit/helper-process 覆盖

| 文件/测试组 | 代表性场景 |
| --- | --- |
| `internal/agent/libpcap/filter_test.go` | 固定组顺序、协议大小写、单端口/范围、raw+structured AND、空过滤 |
| `pcap_test.go` | global header/record、全字段、UTC、连续 sequence、Data 不别名、emitter error |
| `engine_test.go` TestEngineRun | Info 先于 FindPID、eth0 argv、early linkType=0、包和 final Stats |
| TestEngineUsesOriginalBPFFilter | any 强制 LINUX_SLL、snapLen=0、原始 raw 文本、`--`、双过滤合取 |
| TestEngineAppliesPacketAndByteLimitsWithFinalStats | 1 packet/s 的两个 500ms 小数 refill、独立 byte budget、最终细分计数 |
| TestEngineEmitsPeriodicAndFinalStats | 缩短 ticker 后同时观察周期与终止累计快照 |
| TestEngineDeliversFinalStatsAfterFullOutputIsDrained | 输出曾满时 final Stats 最终仍可被 drain |
| TestEngineReportsTerminalTcpdumpKernelDrops | stderr 的 3 个 kernel drops 进入最终 RingBufferDropped |
| TestEngineCleanExitIsUnexpected | 正常 tcpdump 退出仍是错误 |
| TestEnginePreservesReadFailureAfterCleanup | 截断 PCAP 触发 Kill/Wait，保留 UnexpectedEOF |
| TestEngineCancellationTerminatesProcess | ctx 取消调用终止逻辑、Run 返回 Canceled、Wait 已执行 |
| TestEngineUnexpectedExitIncludesStderr / TestEngineBoundsStderr | trim 诊断、保留 ExitError、64 KiB 上限 |

helper 不是 mock 掉整个 Engine：测试启动当前 Go 测试二进制作为子进程，真实写/阻塞/截断 PCAP 和 stderr，以验证 os/exec 生命周期。但它不证明特定 tcpdump/libpcap 版本、真实 netns 或内核抓包行为。

### 11.2 Kind 与 CI

- `TestForcedLibpcapCapture`：StatefulSet 显式 libpcap，观察 TCP。
- `TestAutoFallsBackToLibpcap`：替换为带无效 BPF object 的 Agent，要求实际 mode=libpcap、非空 fallbackReason 和 TCP 包。
- `TestRawDisabledMetadataSurvivesButExportIsRejected`：libpcap metadata 存在、raw 不保留、export 409。
- `TestMixedLinkTypeExportReturnsConflict`：同 Session eBPF→libpcap 新代，跨 link type 导出 409，单代可导出。
- `TestPCAPExportOpensWithTcpdump`：libpcap 抓包后的导出由真实 tcpdump 读取，link type 为 LINUX_SLL 且输出 IP。
- GitHub Actions run `46926038596` 在 `3d9b72e` 的四个 job按共同证据基线 SUCCESS；Kind job包含默认 functional/security。helper unit 与 Kind 不能扩展成所有 tcpdump 版本通过。

### 11.3 性能与 NOT VERIFIED

最终独立 acceptance 的 10 个 Session 显式使用 **eBPF**，8,911,340 live/accepted 等数值不是 libpcap 专项性能结果。overload 同样不能作为 tcpdump 版本矩阵或 live-overload 证明；GitHub CI 不运行 30 分钟 acceptance 或 90 秒 overload。

**NOT VERIFIED**：tcpdump/libpcap 多版本矩阵、各类真实接口/SLL 变体、SLL2、自定义 readiness 信号、hostNetwork 支持、Windows Agent 均无通过证据。Linux 5.8/5.15/6.1/6.6 × amd64/arm64 的 eBPF 矩阵仍全部 NOT VERIFIED；Wireshark GUI/CLI 也未验证，当前只有 tcpdump 读取 PCAP。

## 12. 已知限制与后续修正

1. **Info/readiness 语义偏差**：早期 Info.linkType=0 且早于 FindPID/Start/global header，Running 可先于 tcpdump 可用。若要求真实 readiness，后续必须移动 Info 或增加独立状态，并更新 Controller 和回归测试。
2. **无独立 header 超时**：global header 等待依赖外层取消；不能给调用方承诺固定启动时长。FindPID 扫描也无 context。
3. **早期失败无 final Stats**：FindPID/StdoutPipe/Start 在 Stats finalizer 安装前失败时只有早期 Info 和错误；不能假定每次 Run 都产生 Stats。
4. **周期 Stats 非保证发送**：非阻塞快照可省略；kernel drops 又主要在 Wait 后解析。运维必须读取最终 RPC drain 和 Session 状态，而非依赖固定五秒消息数。
5. **终止写错误被本引擎忽略**：libpcap final Stats emit error 不 join；RPC 层负责 transportDropped/unknown，但完全脱离 RPC 的直接 Engine 调用方需要自己保留该边界。
6. **PCAP/SLL 范围有限**：any 被强制为 cooked v1；非 any 的真实 link type 还受下游 Ethernet/SLL 解码范围限制。SLL2 不是当前支持输出。
7. **跨引擎过滤不等价**：raw BPF 只能由 tcpdump 执行，eBPF 有 VLAN/扩展头/分片和 CIDR family 限制；结构化字段相同不代表所有帧结果一致。
8. **序号和方向限制**：sequence 在限速前分配，rate drop 形成洞；方向总为 unknown。不能用 libpcap 序号连续性证明无内核或 transport 损失。
9. **进程树保证有限**：没有 process group/孙进程遍历；当前保证限于 CommandContext、stdout close 和 Wait。后续若支持更复杂 helper 拓扑，需单独设计进程组所有权和测试。
10. **正常退出不是正常完成**：tcpdump 自主 clean exit 返回 unexpected error并触发无 backfill 重连；调用方不能把它当有限抓包成功。

## 13. 源码索引

- 进程和统计主实现：`internal/agent/libpcap/engine.go`。
- BPF 表达式：`internal/agent/libpcap/filter.go`、`filter_test.go`。
- PCAP：`internal/agent/libpcap/pcap.go`、`pcap_test.go`。
- 子进程回归：`internal/agent/libpcap/engine_test.go`。
- Go limiter：`internal/capture/ratelimit.go`、`ratelimit_test.go`。
- 目标定位：`internal/agent/target/locator.go`。
- 部署工具：`build/Dockerfile.agent`、`cmd/kubecap-agent/main.go`。
- Kind：`tests/e2e/rollout_test.go`、`run.sh`。
- 相邻合同：[公共模式](./04-agent-target-and-mode.md)、[eBPF 对照](./05-ebpf-capture-engine.md)、[Agent RPC 和终止 drain](./07-agent-grpc-and-generation.md)。
