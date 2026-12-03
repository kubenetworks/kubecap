---
title: TC/eBPF 采集引擎
date: 2026-12-03
status: 当前实现（as-built）
scope: bpf2go/CO-RE 对象、C map 与 ring ABI、结构化过滤、双 token bucket、TC attach、共享 Manager 分发、时钟、Stats、terminal error 和清理
---

# TC/eBPF 采集引擎

## 0. 范围与导航

本卷是 Linux eBPF 路径的 as-built 规格，描述当前 C 程序和 Go Manager，而不是泛化的 eBPF 能力声明。产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`；本卷未新增特权内核执行。

- 请求默认值、模式矩阵、目标定位和 Composite 回退见[第 04 卷](./04-agent-target-and-mode.md)。
- 另一条采集路径见[第 06 卷](./06-libpcap-capture-engine.md)。
- Info/PacketBatch/Stats、跨代串行和 transport drain 见[第 07 卷](./07-agent-grpc-and-generation.md)。
- 系统级身份、计数和证据边界见[总技术规格](../technical-spec.md)；内核执行矩阵见[kernel-matrix.md](../../tests/e2e/kernel-matrix.md)。

## 1. 目的、非目标与组件边界

### 1.1 目的

引擎在目标 Pod 的宿主侧 veth 上以 TC ingress/egress 程序抓帧，用宿主 ifindex 选择一个 Session 配置，在内核完成结构化过滤、限速和 snapLen 截断，再通过一个共享 ring buffer 向所有活跃 Session 的 Go subscriber 分发记录。

### 1.2 非目标

- 不支持 hostNetwork 目标、非 any 的逻辑接口、raw BPF、snapLen=0 或 snapLen>2048；这些组合由公共模式层拒绝或转向 libpcap。
- 不提供 uprobe/uretprobe、TLS 明文解密、用户上传 BPF bytecode、完整 Wireshark 协议解析或 VLAN/扩展头全兼容承诺。
- 不用 TC action 阻断、修改或转发业务流量；所有路径返回 `TC_ACT_OK`。
- Manager 的 ownership 和 RPC coordinator 都是 Agent 进程内机制，不是跨多个 Agent 的分布式锁。

### 1.3 调用关系与 owner

```text
Composite.Run
  -> ebpf.Engine.Run
       -> TargetLocator.FindPID / HostInterface
       -> Engine.getManager（互斥、懒加载、进程内复用）
            -> NewManager（rlimit/object/ring/clock/stale TC/readLoop）
       -> Manager.RunCapture
            -> register subscriber + Session/interface ownership
            -> 等前任 cleanup -> session map Update -> TC attach -> Info
            -> packet/Stats 循环 -> final Stats -> detach/map cleanup
  <- capture.Event channel（由 Agent RPC 拥有并关闭）
```

Engine 拥有共享 Manager 的懒加载句柄；Manager 拥有 collection、maps、ring reader、readLoop、subscribers 和 TC attachment；RPC coordinator 另负责等待整个 Capture handler release。Composite 只决定模式，不负责 detach。

### 1.4 输入与输出

| 方向 | 当前数据 |
| --- | --- |
| 输入 | 公共 `capture.Request`、目标宿主 peer ifindex、取消 context、调用方提供的引擎事件 channel |
| 内核输入 | Ethernet skb、sessions hash 中当前 ifindex 的 816 字节 config、CLOCK_MONOTONIC |
| 内核输出 | 16 MiB 共享 ring 中的 45 字节固定头加最多 2048 字节帧数据 |
| Go 输出 | 首 Info、带完整 Session/generation/sequence 的 Packet、累计 Stats、普通/ CapabilityError/ sticky terminal 错误 |
| 不输出 | 用户上传程序、TC 业务阻断结果、ClickHouse 确认、跨代 replay 或应用层脱敏数据 |

## 2. 构建产物、CO-RE 与加载前提

### 2.1 bpf2go 和已提交对象

`internal/agent/ebpf/generate.go` 的 go:generate 使用：

```text
go run github.com/cilium/ebpf/cmd/bpf2go@v0.20.0 \
  -go-package ebpf -target amd64,arm64 -output-dir . \
  bpf bpf/capture.c -- -Ibpf
sh normalize_generated.sh
```

C 源码包含生成的 `vmlinux.h` 及 bpf helper/endian 头，程序 section 为 `tc/ingress`、`tc/egress`，license 为 GPL。bpf2go 生成 Go bindings 和 ELF objects；规范化脚本把 `bpf_x86_bpfel.*`、`bpf_arm64_bpfel.*` 原子替换为 `bpf_amd64.*`、`bpf_arm64.*`，修正 go:embed 并删除旧名，避免重复 Go 符号。四个最终生成文件提交在仓库中。

`make generate-bpf` 调用 `go generate ./internal/agent/ebpf`。`normalize_generated_test.go` 在临时目录连续执行两轮，验证最终文件名、embed 指令和旧文件清理；它不是 ELF 在当前内核可加载的证明。Agent Dockerfile 以 CGO=0 构建 Linux 二进制，并把两个 `.o` 复制到 `/opt/kubecap/ebpf/`；Go 运行时实际使用 bindings 中嵌入的对象，而不是运行时读取该目录。

### 2.2 CO-RE 加载与静态能力差距

生成 bindings 通过 `ebpf.LoadCollectionSpecFromReader` 读取嵌入 ELF，`loadBpfObjects(objects,nil)` 走 cilium/ebpf 的 CO-RE 加载路径。当前没有按内核版本选择对象、没有自定义 BTF 文件路径，也没有运行时下载对象。声明基线是 Linux 5.8+ 和 `/sys/kernel/btf/vmlinux`，但声明不等于矩阵通过。

进程启动的 `HostInfo.BTF` 和 `HostInfo.EBPF` 都只来自 BTF 文件能否 stat。`NewManager` 被第一次 eBPF capture 懒调用时才真正执行：

1. `rlimit.RemoveMemlock()`；失败返回 CapabilityError。
2. 加载 collection；失败关闭前不保留 Manager，返回 CapabilityError。
3. 为 `objects.Events` 打开共享 `ringbuf.Reader`；失败 best-effort 关闭 objects。
4. 成对读取 CLOCK_MONOTONIC/CLOCK_REALTIME，验证生产 ClockConverter 可用；失败关闭 reader/objects。
5. 构造依赖并清理陈旧 KubeCAP TC filters；失败关闭 reader，外层再关闭 objects。
6. 保存 objects 并启动唯一 `readLoop`。

上述初始化错误在 `NewManager` 出口归入 CapabilityError；部分 setup 回滚的 Close 错误被忽略，不覆盖首要加载错误。非 Linux Manager 返回包含 `UnsupportedError{Platform: runtime.GOOS}` 的 CapabilityError，Close 为 no-op。

## 3. C maps、session_config ABI 与 ring 记录

### 3.1 内核对象

| 对象/常量 | 当前定义 | 语义 |
| --- | --- | --- |
| `sessions` | `BPF_MAP_TYPE_HASH`，max_entries=1024 | key 为宿主 ifindex `__u32`，value 为 `session_config` |
| `events` | `BPF_MAP_TYPE_RINGBUF`，16 MiB | 所有 Session 共用的内核到用户态通道 |
| `MAX_FILTER_ITEMS` | 16 | 每个 CIDR/端口数组的固定容量 |
| `MAX_SNAP_LEN` | 2048 | eBPF 最大有效捕获字节 |
| `TOKEN_NS` | 1,000,000,000 | token refill 的一秒分母 |
| Go `sessionConfigSize` | 816 bytes | 写 map 前用 `unsafe.Sizeof` 强制核对 |

`session_config` 的 C 字段顺序为：

```text
session_id[16], generation, snap_len
packet_rate, byte_rate
last_ns, packet_tokens, byte_tokens
packet_fraction, byte_fraction
bpf_spin_lock
protocol_mask
source_cidr_count, destination_cidr_count
source_port_count, destination_port_count
source_cidrs[16], destination_cidrs[16]
source_ports[16], destination_ports[16]
accepted, rate_dropped, packet_rate_dropped,
byte_rate_dropped, ringbuf_dropped
```

生成 Go 类型包含显式 HostLayout 和 padding。`configFromRequest` 先核对 816 字节，再做公共请求校验和 UUID 解析；任何 ABI 尺寸变化都拒绝写 map。IPv4 CIDR 地址放在 16 字节数组的前四字节，IPv6 使用完整 16 字节，prefix 先 `Masked()`；端口以 host integer 存储，C 读取网络包后转为主机序比较。

初始 `packet_tokens=packet_rate`、`byte_tokens=byte_rate`，即两个桶均有一秒预算；last_ns、fraction 和 drop counters 为零。一个 ifindex 同时只能归属一个 Session；同 Session 的新 generation 必须先完成前任清理再 UpdateAny。

### 3.2 固定 ring 头和数据边界

C 使用 native endian 写入固定头。Go 用 `binary.NativeEndian` 读取，因此对象与用户态架构必须匹配。

| 偏移 | 长度 | 字段 |
| ---: | ---: | --- |
| 0 | 16 | Session UUID 原始 16 字节 |
| 16 | 8 | generation uint64 |
| 24 | 8 | `bpf_ktime_get_ns()` 的 mono ns |
| 32 | 4 | 宿主 ifindex uint32 |
| 36 | 4 | original_len=`skb->len` |
| 40 | 4 | captured_len uint32 |
| 44 | 1 | direction：1=ingress，2=egress |
| 45 | captured_len | 从 skb 偏移 0 复制的数据 |

为满足 verifier，ring reservation 固定为 `sizeof(packet_event)+2048`。当前 amd64/arm64 ABI 中结构体因 uint64 对齐而 `sizeof(packet_event)=48`，所以 reservation 为 **2096 字节**；数据偏移仍是 45，45..47 是结构体尾垫，`captured_len` 才定义有效数据长度。Go 接受 sample 长度至少 `45+captured_len`，不要求消除 reservation/对齐产生的额外尾部。

捕获长度取 `min(skb->len,cfg.snap_len,2048)`；结果为零时不产出记录。原始长度始终是 `skb->len`，不是截断长度。`bpf_skb_load_bytes` 失败会 discard reservation，不增加 ringbuf_dropped；reserve 失败才在 spin lock 下增加 ringbuf_dropped。

TC 程序用 `skb->ifindex` 查 sessions。找不到配置、过滤不匹配、限速失败、零捕获长度、reserve/load 失败均返回 `TC_ACT_OK`，所以抓包异常不会主动丢业务流量；抓包损失由相应计数或缺失记录体现。

## 4. 结构化过滤与包解析

### 4.1 无过滤快速路径

当 protocol mask、两个 CIDR count、两个端口 count 全为零时，`packet_matches` 直接接受所有帧，包括非 IP 帧。此时不解析 Ethernet header，ARP 等也可进入 ring。只要任一结构化条件存在，就走下述受限解析路径。

### 4.2 解析伪代码

```text
读取 Ethernet header；不完整 -> 不匹配
若 EtherType == IPv4：
  要求固定 IP header 完整且 IHL >= 5
  要求 IHL*4 指向的完整 IP header 不越界
  family=4；复制 4 字节源/目的地址到 16 字节数组前缀
  protocol=ip.protocol
  TCP/UDP：从 IHL 指定的偏移读取完整固定传输头，取源/目的端口
  ICMP：设置协议 mask，不读端口
若 EtherType == IPv6：
  只要求 40 字节固定头完整
  family=6；protocol=ipv6.nexthdr；复制 16 字节地址
  TCP/UDP：假定传输头紧跟固定 IPv6 头，读取完整固定头与端口
  ICMPv6：设置协议 mask，不读端口
其他 EtherType：不匹配
protocol 组、源 CIDR 组、目的 CIDR 组分别检查
若任一端口组非空且协议不是 TCP/UDP：不匹配
最后检查源端口和目的端口闭区间列表
```

列表内 OR、组间 AND。C 的协议 bit 为 TCP=1、UDP=2、ICMP=4、ICMPv6=8；Go 对协议名转小写后生成 mask。所有 C 解析失败都只是“不匹配”，不会形成 Go parse error，也不会改变 TC action。

### 4.3 明确解析限制

- 不遍历 802.1Q/802.1ad VLAN 头；启用结构化过滤时，Ethernet 后直接是 VLAN EtherType 的包不会按内部 IP 匹配。
- 不进行 IPv4 分片重组；非首片没有可直接读取的 TCP/UDP 头，带端口条件时不能按完整流匹配。
- IPv6 只读固定头 nexthdr，不遍历 Hop-by-Hop、Routing、Fragment、Destination Options 等扩展头；扩展头后的 TCP/UDP/ICMPv6 不会被识别为端到端协议。
- TCP 只要求固定 `tcphdr` 边界，不使用 data offset 定位 payload；这里只做过滤，不做 TCP 重组。
- libpcap 走 tcpdump 编译器，不能据此推断与上述 C 解析逐包等价。

## 5. 内核双 token bucket 的受检小数算法

### 5.1 不变量与决策

包桶和字节桶容量分别为 `Rp=MaxPacketsPerSecond`、`Rb=MaxBytesPerSecond`，ingress/egress 共享同一个 session_config。`rate_allowed` 在 `bpf_spin_lock` 内完成 refill、判定、扣减和计数，因此同 Session 双向不会并发写 bucket。

令 `now=bpf_ktime_get_ns()`：

```text
elapsed = now > last_ns ? now-last_ns : 0
分别 refill packet/byte bucket
last_ns = now

allowed = packet_tokens > 0 AND byte_tokens >= skb.len
若 allowed：
  packet_tokens -= 1
  byte_tokens   -= skb.len
  accepted      += 1
否则：
  rate_dropped += 1
  若 packet_tokens == 0：packet_rate_dropped += 1
  若 byte_tokens < skb.len：byte_rate_dropped += 1
```

失败不扣任何一个桶；同一包可同时增加 packet/byte 两个细分。字节成本是 **原始 `skb->len`**，不是 snap 后长度。C 在时钟倒退时 elapsed=0，但仍把 last_ns 写成当前 now；不要套用 Go limiter“不回拨 last”的不同实现细节。

### 5.2 refill 公式与溢出保护

令 `D=1e9`、`r=rate`、`t=min(tokens,r)`、`f=fraction`、`e=elapsed`。若 `e>=D`，直接得到 `(tokens,fraction)=(r,0)`。否则：

```text
available = r-t
q = r / D                       // 整数 token/ns
m = r % D
若 q != 0 且 e > UINT64_MAX/q：
  直接饱和为 (r,0)              // 防止 e*q 回绕
whole = e*q
partial = e*m + f               // e,m<D，f<D；当前边界下乘加受控
若 whole >= available：饱和为 (r,0)
additional = partial / D
若 additional >= available-whole：饱和为 (r,0)
否则：
  tokens   = t + whole + additional
  fraction = partial % D
```

这保留了亚秒小数余数。例如 1 packet/s 时两个相隔 500ms 的调用共同补出一个 packet token，而不是每次整数除法都把半token丢掉。速率为极大 uint64 时以“满桶”饱和，不以回绕后的低值继续。

Go/libpcap 使用另一份 `bits.Mul64/Div64` 实现，具有相同初始满桶、小数余数、失败不扣和饱和目标，但只由包读取 goroutine 调用且不是并发安全类型；其时钟倒退不回拨 last。两者代码不是同一份实现，详见第 06 卷。

## 6. Manager 注册、代际替换与并发

### 6.1 关键数据结构和锁

| 字段/锁 | 作用 |
| --- | --- |
| `Engine.mu` | 串行懒加载和 Close 取走共享 manager 指针 |
| `Manager.mu` | subscribers、active、bySession、byInterface、closed、terminalErr |
| `Manager.attachMu` | 只串行 KubeCAP 的 qdisc/filter 列举和 attach |
| `GenerationRegistry.mu` | 每 Session 最新注册 generation；Remove 仅在 generation 相等时删除 |
| `subscriber.cleanupMu` | 发布完整 cleanup 结果供 successor/Close 读取 |
| subscriber atomics | sequence、received、sent、queueDropped |
| C `bpf_spin_lock` | 每 ifconfig 的双 bucket 与内核 counters |

`bySession` 和 `byInterface` 都以 subscriber 指针判断当前所有权，避免旧 generation 的 deferred cleanup 删除新注册项。`subscribers` 以 UUID 为 ring 分发索引；`GenerationRegistry` 单独保存 Session 到最新 generation 的映射，不作为跨进程防重放数据库。

### 6.2 RunCapture 的完整状态机

```text
terminal/closed/config/ifindex/接口名/UUID 检查
  -> register(new subscriber)
       若不同 Session 已占用 host ifindex：CapabilityError，无 map/TC
       若同 Session 有 old：bySession 指向 new，但 new 尚未写 map/attach
  -> old.fail(context.Canceled)，等待 old.done 和完整 cleanupResult
       前任清理失败：普通 runtime error；新代不写 map、不 attach、不发 Info
       当前 runCtx 已取消：返回取消
  -> sessions.Update(newIfindex,cfg,UpdateAny)
  -> attach ingress/egress
  -> 成功发送唯一 Info(mode=ebpf,linkType=1,hostInterface,fallbackReason)
  -> 安装 final Stats defer
  -> 循环：subscriber packet / 5s Stats / runtimeErr / runCtx.Done
  -> final Stats（独立 10s）
  -> deferred detach + 注销 + map Delete + 发布 done
```

所有正常 setup 失败发生在首 Info 前，并包装为 CapabilityError，允许 auto 按公共规则回退。已经存在 terminalErr 时，RunCapture 在配置/attach 前直接返回普通 runtime error；register 若观察到 terminalErr 也返回该错误，而不是重新包装成 capability。`errManagerClosed` 在 register 中若无更早 terminal，则经 setup 路径成为 CapabilityError。

Info 发送失败会走 deferred attachment/map cleanup，但 final Stats defer 尚未安装，因此不保证该失败路径再发 Stats。Info 成功后才建立周期和终止 Stats 保证。

### 6.3 代际替换的所有权不变量

1. 新 subscriber 先登记意图，使旧 ring 记录不再被当成新代记录。
2. 同 Session 前任必须完成 RunCapture 的 deferred cleanup；successor 不只是等待 cancel 信号。
3. 跨 ifindex 替换时，旧接口 ownership 和旧 map key 在前任 cleanup 删除，新 key 随后才 Update。
4. map Delete 使用旧 subscriber 自己的 ifindex；successor 的等待防止误删新配置。
5. Agent RPC coordinator 还在更外层等待整个 Capture handler release；两层共同避免同 Agent 内双引擎并行。

## 7. TC attach、优先级和陈旧对象

### 7.1 attach 顺序

Manager 对宿主 ifindex 添加或复用 clsact qdisc，`EEXIST` 被接受。随后分别列出 `HANDLE_MIN_INGRESS` 和 `HANDLE_MIN_EGRESS` filters，把两侧所有 priority 加入同一 used 集合，在 **1..65535** 中选择两侧都空闲的最小值；全部占用返回 `all TC priorities are in use`。

两侧 filter 都使用：

| 属性 | 值 |
| --- | --- |
| Protocol | `ETH_P_ALL` |
| Handle | `netlink.MakeHandle(0,1)`，即 `0:1` |
| Name | 精确 `kubecap` |
| DirectAction | true |
| FD | collection 中对应 CaptureIngress/CaptureEgress 程序 FD |
| Priority | 上述双侧共同空闲值 |

先 FilterAdd ingress，成功记录其指针，再 FilterAdd egress。egress 失败会返回含 ingress 的部分 attachment，由 RunCapture deferred cleanup 回滚。只有两侧都成功才发 Info。

### 7.2 外部竞争与 stale cleanup

`attachMu` 只协调本 Manager 的 KubeCAP 操作。外部进程在 FilterList 后抢占 priority 所造成的 FilterAdd 冲突不会自动重新枚举和重试。Manager 不替换外部 filters，也不删除 clsact qdisc。

NewManager 的 stale cleanup 遍历所有 link 的 ingress/egress，只删除类型为 `*netlink.BpfFilter` 且 `Name=="kubecap"` 的 filters。相似名称、非 BPF filters，以及旧测试/旧实现使用的 `capture_ingress`、`capture_egress` 名称都不会删除。列举/删除时对象已消失可忽略，其他错误中止 Manager 初始化。

## 8. 共享 ring readLoop、包分发和序号

### 8.1 唯一 readLoop 与 sticky terminal

一个 Manager 只有一个 readLoop，为所有 Session 调用 `reader.Read()` 并解复用。`ringbuf.ErrClosed` 是 Close 的正常退出；其他 read error 进入 `failAll`。

以下畸形/转换问题同样是 Manager 全局 sticky terminal：

- sample 短于 45 字节；
- captured_len>2048；
- captured_len 超过 sample 可用长度；
- 16 字节 Session UUID 无法解析；
- mono 到 wall 的时钟转换失败。

`failAll` 只在第一次写入 `terminalErr=fmt.Errorf("eBPF capture runtime: %w",err)`，随后把同一 terminal error 非阻塞写入所有 active subscriber 的容量 1 runtimeErr channel并 cancel。后续新 eBPF capture 在 setup 前被拒绝。此错误不是“当前包坏、其他 Session 可继续”的局部错误。

### 8.2 分发算法

```text
解析 UUID，读取 subscribers[UUID]
读取 record.generation
若 subscriber 不存在或 generation 不等：静默忽略，不增加该 subscriber Received
方向 1/2 -> ingress/egress；其他值 -> unknown
复制 captured bytes
timestamp = clock.WallTime(record.mono_ns)
sequence = subscriber.sequence.Add(1)
received += 1
非阻塞写 subscriber.packets（容量 256）：
  成功：等待 RunCapture 转发到引擎 out
  失败：queueDropped += 1
RunCapture 成功写引擎 out 后 sent += 1
```

sequence 在内部队列之前分配，所以 queue drop 留下序号洞。内核过滤、限速和 ring reserve 失败发生在用户态 sequence 分配之前，不形成相同意义的洞。ring 中的 ifindex 不参与 Go subscriber 查找；查找只认 UUID，再核对 generation。

Packet.LinkType 固定 1，Data 是从 ring sample 的新复制。`received` 包括随后内部 queue 丢弃的匹配记录；`sent` 不是 Agent RPC Send 成功，更不是 Controller/ClickHouse 确认。

## 9. Stats 与时钟转换

### 9.1 周期与终止 Stats

Manager 默认每 5 秒执行一次 session map Lookup，并在 RunCapture 退出前再读一次：

| Stats 字段 | 来源 |
| --- | --- |
| Received/Sent/QueueDropped | Go subscriber atomics |
| RateDropped/PacketRateDropped/ByteRateDropped/RingBufferDropped | 当前 ifindex 的内核 session_config |
| 内核 accepted | 不直接映射到 RPC Stats 字段 |

周期 Stats 使用运行 context，写 out 会等待消费者或取消；map Lookup/发送错误使 RunCapture 返回，但不自动调用 `failAll`。终止 Stats 使用 `context.WithoutCancel(runCtx)` 加 10 秒 timeout，尽量让 RPC finish 在取消后仍能 drain；其错误 join 到引擎返回错误。

终止 Stats 位于 deferred `cleanupCapture` 之前，因此必须在 map Delete 前完成。若 Lookup 失败或 10 秒写超时，不能声称最终快照已交付；RPC 层会依据实际 drain、transport drop 和引擎错误继续核算。

### 9.2 每包动态时钟公式

C 记录 CLOCK_MONOTONIC 域的 `packetMono`。生产 `readClockConverter` 在**每次包转换**时依次读取当前 CLOCK_MONOTONIC 和 CLOCK_REALTIME，不使用启动时固定 offset：

```text
若 packetMono >= currentMono：
  packetWall = currentWall + (packetMono-currentMono)
否则：
  packetWall = currentWall - (currentMono-packetMono)
返回 packetWall.UTC()
```

因此 NTP slew、realtime step 和虚拟机长时间运行后的 wall/mono 分歧会反映到下一包。`readClockConverter` 初始化时先试读一次；运行时任一读钟错误都使 readLoop 进入 sticky terminal。固定 `NewClockConverter(mono,wall)` 仅供确定性测试，不是生产路径。

该公式不把未来 capture timestamp 钳制到当前时间，也不以 ClickHouse 写入时间替代抓包时间。性能 harness 的 live latency 使用共时钟记录器，不能把其他机器 wall clock 差直接当作引擎延迟。

## 10. detach、清理、Close 与错误分类

### 10.1 正常清理顺序

1. 按 ingress、egress 顺序 FilterDel 当前 attachment 中已拥有的 filter。
2. `ENOENT`、`ENODEV`、`ENXIO` 视为对象已不存在；其他 detach 错误 join 并立即 `failAll`。
3. 在 Manager.mu 下按 subscriber 指针身份注销 bySession/subscribers/GenerationRegistry 和 byInterface。
4. 删除该 subscriber 的 host ifindex map key；`cilium/ebpf.ErrKeyNotExist` 忽略。
5. map Delete 的其他错误返回给 RunCapture/Close，但**单独**不会触发 failAll；detach 进入 terminal 是因为 TC 所有权可能仍残留。
6. 发布 cleanupResult，从 active 删除，cancel 并 close subscriber.done；successor 此时才可能继续。

部分 attach rollback 也走同一清理。若首次 attach 的 CapabilityError 与 rollback cleanup error join，Composite 的 `errors.As` 仍能在无事件时识别 CapabilityError；同时 Manager 的 detach terminal 会保留并拒绝后续 eBPF setup。这两个机制不能互相替代。

### 10.2 terminal 来源与新请求行为

| 来源 | 是否 sticky/failAll | 对 Composite 的典型意义 |
| --- | --- | --- |
| 初始定位、配置、memlock、对象、map Update、普通 attach 失败 | 通常否，按 setup 清理 | 无事件 CapabilityError；auto 可回退 |
| predecessor cleanup 失败 | predecessor 的 detach 可能已 sticky | 新代普通错误，不写 map/attach/Info |
| ring 非 ErrClosed read error | 是 | 已发 Info 后运行期错误，不回退 |
| 畸形 ring/UUID/clock error | 是 | 同上 |
| detach 或 partial rollback detach error | 是 | terminal 保留；是否回退还看首事件与错误链 |
| map Delete/周期 Stats Lookup 单独失败 | 不因此 failAll | 返回并 join 给当前流 |
| Manager closed | closed 阻止注册 | 无更早 terminal 时按 setup CapabilityError 处理 |

terminal 后新请求得到普通 runtime error，避免把已有全局故障简单当成“当前节点不支持 eBPF”。但调用方仍须按完整错误链和是否已发事件理解 Composite，不应增加未实现的错误分类假设。

### 10.3 Close 幂等与资源顺序

`Manager.Close` 由 `sync.Once` 包裹：

1. 标记 closed，快照 terminalErr 和全部 active subscribers。
2. 对每个 subscriber 调用 `fail(errManagerClosed)`，促使其退出。
3. 关闭 ring reader，等待 readLoop 退出。
4. 等待每个 subscriber.done，收集其完整 cleanupResult。
5. 关闭 programs/maps collection。
6. join 既有 terminal、reader close、subscriber cleanup 和 object close 错误；重复 Close 返回同一 closeErr。

Engine.Close 先在 Engine.mu 下取走并清空 manager 指针，无 manager 时返回 nil。Agent 进程关闭时，gRPC GracefulStop 与共享 eBPF Close 共用一个总 10 秒预算，而不是各自 10 秒；超时后强制 gRPC Stop，剩余预算耗尽则报告 Close 超时。

## 11. 可观测性、安全和敏感数据边界

- Stats 是定位损失的主要来源，但 `Received-Sent` 不是全网卡丢包公式；内核过滤、ring reserve 和用户态 queue 位于不同观测点。
- PacketRateDropped/ByteRateDropped 是 RateDropped 的细分。Controller 的 Session 汇总只加 RateDropped+RingBufferDropped+QueueDropped，避免双计。
- Agent RPC 最终 QueueDropped 还可能叠加 transportDropped；eBPF Manager 自身的 QueueDropped 只覆盖 subscriber queue。
- 原始帧可能包含凭据、HTTP target/header/body 和其他敏感 payload。Agent 不做协议脱敏；授权、动态脱敏、raw TTL 和导出权限由 Server 负责。
- 只加载仓库构建并嵌入的对象，没有任意 BPF bytecode API。hostNetwork 目标仍在公共模式层拒绝。
- TC 始终 DirectAction+TC_ACT_OK，不主动阻断业务包；但高权限 Agent、TC 所有权残留和 sticky terminal 都需通过 Agent 日志、Session 状态及受控节点运维诊断。
- 当前 `kubecap_agent_fallback_total` 等方法存在但没有生产调用；不能用缺失的 fallback 时间序列证明没有回退。Agent packet/drop 指标的实际接线见第 07 卷。

## 12. 端到端示例：同 Session 新 generation 替换

```text
Controller                Agent RPC coordinator       eBPF Manager/内核
   | Capture(S,G=2)             |                            |
   |-------------------------->| latest=2,pending=2         |
   |                           | cancel active(G=1)          |
   |                           |--------------------------->| G1 final Stats
   |                           |                            | detach G1 ingress/egress
   |                           |                            | 注销 G1/map Delete
   |                           |<-- 整个 G1 handler release -|
   |                           | active=2                   |
   |                           |--------------------------->| Update(ifindex,G2 cfg)
   |                           |                            | attach G2 两侧
   | Info(ebpf,1,veth...)       |<---------------------------|
   |<--------------------------|                            |
   | Packet(S,2,seq=1...)       |<---------------------------|
```

若 G1 detach 失败，G2 不更新 map、不 attach、不发 Info；Manager sticky terminal 还会影响其他 active eBPF subscribers。若 G3 在 G2 pending 时到来，coordinator 将 latest 提为 3，G2 放弃，G3 等原 active 完整释放；精确仲裁见第 07 卷。

## 13. 测试、CI、Kind 和性能证据

### 13.1 unit 与 fake-kernel 覆盖

| 文件 | 代表性覆盖 |
| --- | --- |
| `internal/agent/ebpf/config_test.go` | 816 字节 ABI、UUID、满桶初值、协议大小写、CIDR Masked、非法协议/CIDR/端口/rate |
| `clock_test.go` | 正/负 mono 差、UTC、30 分钟 wall/mono 分歧后 10ms 前数据仍在过去 |
| `manager_test.go` | GenerationRegistry 替换和旧代 Remove 不擦除新代 |
| `manager_other_test.go` | 非 Linux 的 UnsupportedError/CapabilityError 和 no-op Close |
| `normalize_generated_test.go` | 生成物重命名、embed 修正、重复执行和旧文件删除 |
| `manager_linux_test.go` | fake ring 按 UUID/gen 分发、畸形记录、优先级、Stats、cancel、跨接口替换 |
| 同上 | 两代/三代等待、前任 detach 失败、partial rollback、sticky terminal、并发/幂等 Close、精确 stale 名称、Engine peer 定位 |

`manager_linux_test.go` 有 Linux build tag；默认 Darwin 不会执行它。fake ring/netlink 能验证 Go 状态机，但不能替代 verifier、真实 TC 和内核 ring 行为。

### 13.2 特权 Linux 测试

`capture_integration_test.go` 文件 tag 是 **linux**，不是 `integration`。`TestVethCapture`、`TestManagerCapture`、`TestStaleFilterCleanup` 另要求 `KUBECAP_EBPF_TEST=1` 和特权 Linux，否则 Skip。

- TestVethCapture：方向/snapLen/非 IP、IPv4/IPv6 协议/端口/CIDR、截断 TCP、整数与小数 refill、ring drops。
- TestManagerCapture：真实 Manager Info、双向 sequence、取消、filters 脱离和 map key 删除。
- TestStaleFilterCleanup：真实 veth 上删除精确 kubecap，保留 kubecap-foreign。

当前 CIDR 集成用例证明 `192.0.2.0/24` 不匹配 `2001:db8::...`，但没有覆盖 `/0` 或刻意同字节跨族地址，因此不能用来否定 family 缺陷。

### 13.3 Kind、CI 与性能

- Kind `TestEBPFCapturesHTTPDNSTCPAndUDP` 覆盖显式 eBPF 的 HTTP/DNS/TCP/UDP；`TestAgentRestartCleansTCAndRestoresCapture` 要求 generation 推进、TCP 恢复且 direct-action filter 数量不增加。
- GitHub Actions run `46926038596` 在 `3d9b72e` 的四个 job按共同证据基线均 SUCCESS。unit job 会编译 Linux 测试，但没有 `KUBECAP_EBPF_TEST=1` 时三个特权入口 Skip；Kind job只跑 functional/security。
- 最终独立 Kind acceptance 环境为 arm64 Linux 6.8/kindnet，10 个显式 eBPF Session；livePackets 与 ClickHouseAcceptedDelta 均为 **8,911,340**，live gap/read error/future-dated/internal queue drop 均为 0，live p95=511.616751ms，max Server RSS=160,579,584 bytes。
- 最终 overload 有 Agent queue 1,702、ingest queue 260、ingest write 29,107，总 drops 31,069；它没有 live recorder，零 live 字段不能作为 eBPF live-overload 证明。性能运行不在上述 CI 中。

**NOT VERIFIED**：Linux 5.8/5.15/6.1/6.6 × amd64/arm64 八行全部未执行验证；其他 CNI、其他内核、privileged amd64、VLAN/IPv6 扩展头/IPv4 分片和完整跨引擎过滤矩阵也未形成通过证据。Wireshark GUI/CLI NOT VERIFIED；当前只有 tcpdump 实际读取 PCAP 的证据。

## 14. 已知限制与所需后续修正

1. **CIDR 地址族正确性缺口**：`struct cidr` 只有 bits+addr[16]，没有 family；`cidr_contains` 只以当前包 family 限制 bits 上限。IPv4/IPv6 `/0` 都会立即匹配另一族，短前缀也可能按相同前导字节跨族误匹配。后续必须在 ABI 和 C 比较中保存并校验 family，并添加 `/0`、IPv4→IPv6、IPv6→IPv4 同字节回归。
2. **VLAN/分片/扩展头覆盖不足**：启用结构化过滤时，相关流量可能不匹配；若需支持，必须实现有界解析循环、verifier 可接受的边界检查和真实内核测试，不能只改文档。
3. **GetInfo 能力过宽**：EBPF=true 不证明 memlock/verifier/ring/TC/权限可用；显式 ebpf 可能失败，auto 依赖无事件 CapabilityError 回退。
4. **全局 sticky 故障半径**：单个畸形 ring、读钟或 detach 错误会影响共享 Manager 的所有 active eBPF Session；需要受控修复节点状态或替换 Agent，不能期待下一包自动恢复。
5. **TC 外部竞争**：只避免误删外部对象，不解决外部并发 priority 冲突；当前不自动重试，clsact 和外部 filters 也不会被 KubeCAP 清理。
6. **陈旧名称边界**：启动只清精确 kubecap；旧 capture_ingress/capture_egress 名称可能残留，需要显式迁移/运维处理，不能扩大名称匹配而误删外部对象。
7. **序号与计数非无损证明**：queue/rate 可形成洞，ring reserve 失败不分配用户态序号；Stats 各字段观测点不同。跨代 sequence 从 1 重启，必须始终使用 `(SessionID,generation,sequence)`。
8. **生产时钟读取成本与误差**：每包读取两个时钟可跟踪分歧，但不构成零成本或硬实时保证；初始化和运行读钟失败均可终止采集。
9. **启动回滚诊断有限**：NewManager 部分 setup 失败的 best-effort Close 错误被忽略；terminal 和正常 Close 路径才显式 join 多类清理错误。

## 15. 源码索引

- C 程序与内核 ABI：`internal/agent/ebpf/bpf/capture.c`、`vmlinux.h`。
- 生成入口和 bindings：`internal/agent/ebpf/generate.go`、`normalize_generated.sh`、`bpf_amd64.go/.o`、`bpf_arm64.go/.o`。
- Go 配置与分发：`internal/agent/ebpf/config.go`、`manager_linux.go`、`registry.go`。
- Engine、时钟和非 Linux：`engine_linux.go`、`clock.go`、`manager_other.go`。
- 测试：`config_test.go`、`clock_test.go`、`manager_test.go`、`manager_linux_test.go`、`capture_integration_test.go`、`normalize_generated_test.go`。
- 构建和运行：`build/Dockerfile.agent`、`Makefile`、`cmd/kubecap-agent/main.go`、`shutdown.go`。
- 相邻合同：[公共模式与定位](./04-agent-target-and-mode.md)、[libpcap 对照](./06-libpcap-capture-engine.md)、[RPC/framing/coordinator](./07-agent-grpc-and-generation.md)。
