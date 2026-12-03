---
title: 验证、实测证据与验收当前状态
date: 2026-12-03
status: 当前实现（as-built）
scope: 测试金字塔、build tags、CI、Kind、ClickHouse、Web、性能门限与完成定义
source_baseline: f8d7130aa06992aaac88fc354b26e165d039bf8f
verification_baseline: GitHub Actions run 46926038596；3d9b72e SUCCESS
---

# 19. 验证与验收

## 19.1 目的、范围与证据纪律

本分册区分静态覆盖、当前 CI、独立 Kind/性能实测和 NOT VERIFIED。`PASS` 只用于有明确执行记录的对象；审查 READY、编译成功、另一个内核的 PASS 或测试文件存在都不能替代目标环境执行。

非目标：伪造缺失矩阵、把历史性能值混成一次运行、上传敏感证据、把可选 RED fixture 隐藏为“全绿”，或在文档中实现 B/C/D。产品行为见[总规范](../technical-spec.md)，指标解释见[运行手册](18-observability-and-runbook.md)，后续缺口见[限制与路线图](20-limitations-and-roadmap.md)。

| 基线 | 当前可采用的事实 |
| --- | --- |
| 产品源码 | 产品行为基线为 `f8d7130aa06992aaac88fc354b26e165d039bf8f`；其后 `3d9b72e` 增加文档并只修一个测试等待条件，未改变产品行为。 |
| 产品最终审查 | `7a6917063b696cf037037848917935a2537f9401` 范围 READY，无 Critical/Important/must-fix Minor；不是全支持矩阵批准。 |
| 当前 CI | [run 46926038596](https://github.com/kubenetworks/kubecap/actions/runs/46926038596) 在 `3d9b72e` SUCCESS，unit/integration/Web/Kind 四 job 全通过。 |
| 独立性能 | 最终保存的默认 acceptance/overload 运行，三节点 arm64 Linux 6.8 Kind；采用 8,911,340 等最终值。 |
| 完整 A completion | **NOT VERIFIED**：八行 kernel matrix、Wireshark、真实 uninstall、真实 CA rotation 等仍有缺口。 |

本卷只记录证据，不声称编写文档时重新执行了全部测试。最终性能本地目录是易失证据，不作为公开下载链接；仅引用非敏感数值。

## 19.2 完整测试金字塔与入口

| 层级 | 命令/入口 | 覆盖与明确排除 |
| --- | --- | --- |
| 静态/unit | `go test ./... -count=1`；Make `test` 为普通 `go test ./...` | 默认 tags；Linux 编译/运行 Linux 单测，但特权 eBPF 入口无 env 时 Skip。 |
| Race | `go test -race ./... -count=1 -timeout=15m` | 默认 tags 的并发路径，不含 integration/e2e tags。 |
| Vet | `go vet ./...` | 静态检查，不是协议/集群实测。 |
| Helm | `helm lint charts/kubecap --set clickhouse.dsn=...`、`bash charts/kubecap/tests/render_test.sh`；Make `helm-test` | 模板、嵌入、RBAC、NetworkPolicy、seccomp 和安装约束。 |
| ClickHouse integration | `go test -tags=integration ./... -count=1 -timeout=20m`；Make `test-integration` 无 count/timeout | 普通测试加 9 个真容器场景；不加 e2e tag。 |
| Web unit | `npm --prefix web test -- --run` | Vitest jsdom，7 文件、67 个展开场景。 |
| Web build | `npm --prefix web run build` + `git diff --exit-code -- web/dist` | TypeScript、Vite、提交 bundle 一致性。 |
| Browser | `npm --prefix web run test:e2e` | Chromium、两条 Playwright；真实 Router/UI，fake K8s/Store/Hub。 |
| Kind functional/security | `bash tests/e2e/run.sh`；Make `e2e` | 默认三节点；`-skip TestPerformance`，不做 30 分钟 acceptance/overload。 |
| 特权 eBPF | `KUBECAP_EBPF_TEST=1 go test ./internal/agent/ebpf ...` | 需特权 Linux；默认 CI 只 Skip 三个真实入口。 |
| Performance | `KUBECAP_E2E_PERFORMANCE=1 ... bash tests/e2e/run.sh` | 独立 opt-in；acceptance 后 overload，当前 CI 不运行。 |
| 可选 Node API | `npm --prefix web run test:api` | 不在 Vitest/CI；当前 **RED fixture**，见 19.7。 |

没有 Web/performance 专用 Make target；performance 必须直接设置环境调用 run.sh。构建入口由 `make build-cli`、两个 Dockerfile 和 CI/Kind 覆盖，但本地旧 `bin/kubecap` 不属于证据。

## 19.3 Build tags、平台门与静态入口清单

| tag/门 | 当前位置与效果 |
| --- | --- |
| 默认 | 大部分 `*_test.go`；不包含 integration/e2e 专属文件。 |
| `integration` | 唯一直接文件是 `internal/storage/clickhouse/integration_test.go`，9 个 top-level tests。不存在 `tests/integration/` 目录；该路径仅作反例说明。 |
| `linux` | `internal/agent/ebpf/capture_integration_test.go` 虽名含 integration，实际 tag 是 linux；另有 Linux manager fake ring 测试。 |
| `!linux` | `manager_other_test.go` 验证非 Linux unsupported。 |
| `e2e` | `tests/e2e/{rollout_test.go,performance_test.go,performance_evidence_test.go}`，共 28 个 top-level tests。 |
| `KUBECAP_EBPF_TEST=1` | 额外开启 `TestVethCapture`、`TestManagerCapture`、`TestStaleFilterCleanup`；否则 Skip，不能当 PASS。 |
| `KUBECAP_E2E_PERFORMANCE=1` | acceptance/overload 的真实 cluster gate；普通 run 排除 TestPerformance 前缀。 |

当前静态扫描共 **437 个 top-level Test 入口**，它是场景清单，不表示同一命令/平台全部运行或全部 PASS：

| 包/分组 | 入口数 | 主要测试文件/领域 |
| --- | ---: | --- |
| `api/kubecap/v1alpha1` | 4 | defaults、workloadRef Go/CRD immutability |
| `charts` | 1 | 内嵌 Chart helpers |
| `cmd/kubecap` + `cmd/kubectl-cap` | 2 | 两入口 legacy OIDC 插件 |
| `cmd/kubecap-server` | 4 | export capacity、共享关闭期限、Store 关闭顺序、final flush |
| `cmd/kubecap-agent` | 1 | GracefulStop 与 eBPF Close 共享期限 |
| `internal/agent` | 5 | Composite pre-event capability fallback 全分支 |
| `internal/agent/ebpf` linux/default/!linux | 25/8/1 | fake ring/TC、真实特权入口、config/clock、unsupported |
| `internal/agent/libpcap` | 18 | helper 子进程、BPF、PCAP、限速、Stats、stderr/退出 |
| `internal/agent/rpc` | 44 | conversion、Info/framing、coordinator、deadline、Stop、mTLS、drain |
| `internal/agent/target` | 13 | qualified ID/cgroup/netns/peer/stderr |
| `internal/auth` | 25 | Token/session、SAR cache/fail closed、redaction |
| `internal/buildinfo` | 2 | dev、链接版本优先于环境 |
| `internal/capture` | 8 | 模式/hostNetwork、checked fractional token bucket |
| `internal/cli` | 12 | install/uninstall、token/namespace/CA/CSRF/Secure loopback |
| `internal/controller` | 49 | oldest/owner/rollout、generation、pre-Info Stop、unknown、mTLS/version |
| `internal/ingest` | 32 | queue/drop/publish/final flush、Hub gap、flow/HTTP/DNS |
| `internal/observability` | 6 | metrics/audit/admin 安全边界 |
| `internal/platformtls` | 14 | 固定 URI、leaf renewal、三阶段、Ready gate、恢复、混合握手 |
| `internal/protocol` | 67 | decode、乱序/重传/FIN/RST、budget、HTTP/DNS 关联与超限 |
| `internal/serverapi` | 47 | auth/policy/query/live/export/static/readiness |
| `internal/storage/clickhouse` default/integration | 12/9 | retry/TTL/query 单测与九场景真容器 |
| `tests/e2e` | 28 | 13 个主流程、clock probe、performance 与 evidence helpers |

单元覆盖的关键不变量包括：完整包/消息 key、同 Session 新代等待旧 handler release、首 Info、发布在写成功后、终态 unknown 粘滞、授权 fail closed、确定性 canonicalization、PCAP 预提交 spool、浏览器 auth/namespace epochs。它们不能证明真实内核、CNI 或外部依赖矩阵。

## 19.4 当前 CI：工作流与 run 46926038596

工作流在 PR、push master、workflow_dispatch 触发；permissions 仅 contents read，按 workflow+PR/ref concurrency 并取消旧运行。四个独立 Ubuntu 24.04 job：

| Job | timeout/环境 | 实际步骤 | 不覆盖 |
| --- | --- | --- | --- |
| Go unit and race tests | 20min；go.mod Go | `go test ./... -count=1`；`go test -race ./... -count=1 -timeout=15m`；`go vet ./...` | integration/e2e tags；三个特权 eBPF 入口无 env 时 Skip。 |
| ClickHouse integration tests | 25min；Docker | `docker info`；`go test -tags=integration ./... -count=1 -timeout=20m` | e2e、kernel matrix、其他 ClickHouse 版本。 |
| Web unit, build, and browser tests | 20min；Node 24 | npm ci、Vitest、build+dist diff、Chromium、2 个 Playwright；诊断 7 天 | 不执行 `npm run test:api`；不是 Kind 浏览器。 |
| Three-node Kind end-to-end tests | 50min；Kind v0.30.0、Helm v3.18.4、tcpdump、Docker | 默认 `bash tests/e2e/run.sh`；日志/txt/json/resources 7 天；总是删 Kind | 不设 performance env；不跑 30min/90s 性能、Wireshark、kernel matrix。 |

**当前结果：run 46926038596 在 `3d9b72e` SUCCESS，四个 job 全部通过。** 这取代较早“只有工作流定义”的状态，但不扩大未执行覆盖，也不是对 `3d9b72e` 的新全量产品审查。

Kind artifacts 明确排除 kubeconfig、PEM、token、PCAP payload；browser diagnostics 失败也收集。artifact 保留期不是长期 release evidence 保存策略。

## 19.5 真实 ClickHouse 25.8 integration：9 个场景

`internal/storage/clickhouse/integration_test.go` 每个场景启动 `clickhouse/clickhouse-server:25.8` testcontainer，等待 native 9000 和 HTTP 8123 `/ping`，startup 120s，并自行 Terminate。当前 CI integration job 已成功执行这些场景。

1. **TestBatchRoundTripAndCoverage**：重复 WriteBatch 后 canonical query 只有一条，精确 key/raw round trip；accepted packet/raw metrics 各记录两次实际接受。
2. **TestProtocolMessageBatch**：HTTP/DNS 双向消息、request association、123456789ns/42ms latency、packetSequences、重复写、QueryMessages 和 wrong-namespace 隔离。
3. **TestProtocolMessageCanonicalOrderBreaksEveryColumnTie**：STOP MERGES 下，对 timestamp、packet sequence、protocol、direction、request seq、method、target、HTTP status、DNS query/type/response、latency、details、packetSequences 每列构造逆序版本，验证 canonical winner。
4. **TestProtocolMessageFiltersSelectVersionsBeforeCanonicalRanking**：protocol/time/namespace 条件先选择匹配版本，再做 canonical ranking。
5. **TestPacketFiltersAndCursor**：Session/generation/workload/pod/protocol/either IP+port/time、两页 cursor、source/destination IP/port 四个方向，以及 namespace SQL 注入字符串无结果。
6. **TestPacketSummaryFilterPrecedesCanonicalLimitAndCursor**：summary 大小写匹配先于 limit/cursor。
7. **TestCanonicalDedupAcrossPartitionsAndPages**：跨日分区重复 key 的 canonical 版本、分页、coverage、raw stream 和 ReadRawPacket 都选同一版本。
8. **TestExportCoverageAndRawStream**：单/全 generation total/missing/truncated/link types/time bounds；StreamExport metadata+nullable raw snapshot；raw 顺序/内容/UTC；wrong namespace；callback error；missing/orphan raw not found。
9. **TestMigrateTTLAndOrderKeys**：packets/raw 用 eventTime、messages 用 messageTimestamp，ReplacingMergeTree、eventDate partition、order keys，168h/24h 改成 72h/3h 后仍正确。

这些结果只支持 ClickHouse 25.8 的当前测试拓扑；不证明其他版本、旧 schema 通用列迁移或跨表事务。

## 19.6 Kind functional/security harness 与案例

Harness 创建三节点 Kind（1 control-plane+2 workers）、kindnet、ingress-nginx v1.12.1、ClickHouse 25.8，构建/加载 host-architecture images，部署 static-Go no-shell workloads。默认 Helm，也可 `KUBECAP_E2E_INSTALLER=cli`。每个 Kind node 自动安装 Chart seccomp profile；这不是生产节点准备证据。

脚本要求 go/docker/kind/kubectl/helm/openssl/curl/tcpdump，performance 另要求 Node、锁定 Web deps 和 Chromium。拒绝覆盖同名集群；失败保留集群与证据，成功默认删除，`KUBECAP_E2E_KEEP=1` 保留。直接 go test 必须显式 kubeconfig、base URL、两个 CLI 路径和 ingress CA，绝不静默使用开发者 current context。

最终保存的手工 functional/security 输出 PASS **269.186s**；当前 CI Kind job 也成功。13 个主流程：

1. `TestRolloutCreatesNewSession`：新 Pod UID/新 Session，旧新 HTTP 均可见，新 Session 为 eBPF。
2. `TestEBPFCapturesHTTPDNSTCPAndUDP`：显式 eBPF 的 HTTP/DNS/TCP/UDP 子场景。
3. `TestForcedLibpcapCapture`：StatefulSet 强制 libpcap TCP。
4. `TestAutoFallsBackToLibpcap`：无效 BPF object 下 auto 真回退且有 fallbackReason。
5. `TestExplicitEBPFRejectsBPFFilter`：400 且提示 libpcap。
6. `TestHostNetworkIsUnsupported`：Failed/HostNetworkUnsupported，不退化整节点抓包。
7. `TestRawDisabledMetadataSurvivesButExportIsRejected`：metadata/detail 无 raw，export 409。
8. `TestMixedLinkTypeExportReturnsConflict`：同 Session eBPF→libpcap 新 generation；跨 link types 409，单代 200/PCAP。
9. `TestRBACUsersPayloadDenialAndCLIApply`：capture-only 不能读，viewtraffic 可读不能 export/mutate，viewpayload 可 export，CLI apply/list。
10. `TestHTTPSIngressAndLocalhostForwarding`：HTTPS Sessions+Secure cookies，kubecap/kubectl-cap 两个 localhost forwarding。
11. `TestAgentRestartCleansTCAndRestoresCapture`：Agent 删除/替换后 generation 推进、TCP 恢复、TC direct-action 数量不增。
12. `TestClickHouseOutageReportsDropsAndRecovers`：outage 新 drops、恢复 Written 增长、API 可见、API drops 一致；该次 outage delta=**2969**、post-recovery Written delta=**7690**、visible=**10**、generation=**10**。
13. `TestPCAPExportOpensWithTcpdump`：tcpdump 真读 PCAP，link type LINUX_SLL 且输出 IP。

默认 `-skip TestPerformance` 留下 24 个 top-level tests，包括 60 秒 `TestLiveLatencyClockDomainProbe` 和 evidence helpers。辅助 gates 还验证 Session 稳定、独立计数、queue-drop/occupancy、live window、smoke/acceptance 输出隔离、outage recovery 以及 kernel-matrix 测试选择拒绝 `no tests to run`。

## 19.7 Web/Vitest、Playwright 与 RED fixture

Vitest include 为 `src/**/*.test.{ts,tsx}`，jsdom、restoreMocks。最终 CI 通过 7 文件、67 个展开场景：App 47、api 8、HexView 3、LoginForm 1、PacketTable 2、PolicyForm 4、ProtocolTree 2。

| 区域 | 代表场景 |
| --- | --- |
| App gap/recovery | inclusive range、legacy zero、multi-generation ranges、queued gap、cursor 耗尽、live buffer、6 页/6000 包仅留 5000、后页失败不泄露、最早失败重试、auth 失效；compacted ranges 使用**小写合成 fixture**，不是真实 Server JSON。 |
| Session/resources | counters、unknown loss、fallback、Ready 文本、2s polling、policy 后刷新、policy/workload 403 不阻断、namespace away/back 和 logout/relogin deferred policy 六组。 |
| Detail/live/filter | 选择后 raw、403/缺失提示、乱序 latest-wins、logout detail 失效、pause/resume、IP/port/time、snapshot 与 live/recovered 合并。 |
| Messages/export | flow/request association、packetSequences、375ms latency、missing=2+truncated 持久警告、namespace/Session/logout deferred export 六组及旧身份失效。 |
| Client/components | cookies/CSRF/query/ApiError、重连/full gap、batch 顺序、虚拟表、协议树 byte range、hex+ASCII、有限 rate 默认。 |

Playwright 配置为 Chromium/headless、单 worker、45s/test；Go `web/e2e/testserver` 使用真实 production Router 和嵌入 UI，但 K8s、Store、Hub 是确定性 fake：

1. Token 登录→namespace/Session→创建 policy→live connected→packet 9→method offset→hex/ASCII 高亮 GET→pause 隐藏 10/显示 buffered→resume→**无 `Ranges` 的 legacy 顶层 gap** HTTP 恢复 11→指定文件名 PCAP 下载并检查微秒 magic `d4 c3 b2 a1`→SPA `/analyzer/packets` fallback。
2. viewtraffic-only 用户详情和导出均看到 viewpayload 要求。

这些 Playwright 步骤不覆盖 compacted ranges。当前 Server 实际输出大写 `Generation/FromSequence/ThroughSequence`，浏览器读取小写且非空 ranges 不回退顶层；单代/多代真实 wire-to-recovery 均为未覆盖的正确性缺口 COR-06，不得由 legacy gap 通过推断其恢复正确。后续修正必须增加真实 Server JSON→浏览器的单代和多代 compacted-gap 回归。

性能 evidence 内嵌的真实 Kind Playwright UI counter 采集不是第三个 `web/e2e` spec。

**可选 RED fixture**：`web/src/api.test.mjs` 有两个 Node tests，但不在 Vitest include/CI。第 37 行对 `{blob,missing,truncated}` 返回值直接调用 `arrayBuffer()`，应读取 `.blob`；当前 `npm --prefix web run test:api` 不得宣称通过。它是测试维护项，不是 PCAP 产品回归证据。67/67 Vitest 与 2/2 Playwright 不等于所有 Web 脚本通过。

## 19.8 60 秒同 clock-domain probe

最终 `TestLiveLatencyClockDomainProbe` 实测：2 Sessions、**11424 samples**、**60.000924279s**、domain=`kind-linux-vm`，p95=**504.951125ms**、min=**19.022708ms**、max=**543.951042ms**、mean=**1066 bytes**，futureDated/gaps/readErrors 全 0。

recorder 与 capture 在 Kind Linux VM 共时钟；future-dated 不 clamp、不丢弃、不做 offset 修正。该 probe 不是 30 分钟 acceptance 的替代品。

## 19.9 Performance acceptance：资格、测量边界与 gates

只有 `KUBECAP_E2E_PERFORMANCE=1` 才运行。固定 10 Sessions，默认 warmup=2m、测量=30m、aggregate target=5000 captured pps、约 1KiB UDP。qualifying 要求 duration **恰为** 30m、warmup≥2m、pps=5000；非 qualifying 参数写 `performance-smoke.json` 和 NOT VERIFIED，即使测量断言通过也不成为 acceptance。

所有 WebSocket 在共享 start 前连接，recorder 在 Kind Linux VM 内与 capture 共时钟。warmup/start/end 必须 Session ID、Pod UID、Running phase、generation 稳定。quiesce/settled boundaries 让 live 样本和 persisted delta 描述同一区间，counter 不重置。

门槛：

- offered/captured pps 均在 target ±20%；mean packet 900..1200 bytes。
- actual collection≥请求时长，每 Session 有 live window，live samples>0。
- live p95≤2s，future-dated=0、clock domain=`kind-linux-vm`、read errors=0。
- recorder gaps=0、每 Session WebSocket gap delta=0、live samples==persisted delta。
- Server max RSS≤2GiB且不呈 post-warmup 逐样本单调增长。
- internal queue drops=0且已知；所有 drop 精确对账。准确计数的非 queue kernel/reader loss不额外要求 total=0。
- queue occupancy 覆盖所有 Session且不超实际容量。
- API/UI/独立 Agent/ingest/ClickHouse 计数一致；ClickHouse accepted packet delta==ingest Written delta。

计数公式为 `offered=Session.Received delta/actualDuration`、`captured=Agent RPC received delta/actualDuration`、`persisted=ingest Written delta/actualDuration`。live latency 不是写延迟；性能语义详见[运行手册](18-observability-and-runbook.md)。

## 19.10 Acceptance 最终精确实测

最终独立运行没有 duration/rate/assertion override。环境为三节点 Kind、arm64、Linux `6.8.0-117-generic`、kindnet、BTF available、ClickHouse 25.8。

| Acceptance 项 | 最终值 |
| --- | ---: |
| 资格/结果 | `verificationStatus=PASS`、`acceptanceEligible=true`、`acceptancePass=true`、errors=[] |
| 测量/warmup | `30m0.000961817s` / `2m` |
| target pps | 5000 |
| observed offered/captured/persisted pps | 4950.7417990513195 / 4950.7417990513195 / 4950.7417990513195 |
| livePackets / ClickHouseAcceptedDelta | **8,911,340 / 8,911,340** |
| mean packet bytes | **1066** |
| live p95 / min / max | **511.616751ms / 15.351292ms / 722.7945ms** |
| live gap events / total WebSocket gaps / read errors / future dated | 0 / 0 / 0 / 0 |
| max Server RSS / post-warmup monotonic | **160,579,584 bytes / false** |
| memory/metric/session samples | 各 61 |
| totalReportedDrops / internalQueueDrops | 0 / 0，`internalQueueDropsKnown=true` |
| Agent other/queue/rate/ring_buffer；ingest abandoned/write | 全 0 |
| queue capacity / 全局最大观测深度 | 10000 per Session / **16** |
| ClickHouse write calls/attempts/failures/retries | 69,952 / 69,952 / 0 / 0 |
| 覆盖/对账 | 10 Sessions 全覆盖；API drops、UI counters、独立 counter deltas 全匹配 |

较早修复报告中的历史运行值不属于本次最终结果，不能与本表混用。

## 19.11 Overload：资格、流程与 gates

固定 2 Sessions，默认 requested duration=90s、target=50000 pps；分正常、ClickHouse outage、恢复三段。outage 前建立 settled baseline，停库后要求新增 drop 和 failed attempts，再恢复数据库和流量。恢复后每个 Session 必须 Written 增长且 query-visible，不能用 generation 变化冒充 retry 证据。

门槛：实际 drops>0、outage drop delta>0、outage write failures>0；独立/API/UI 计数对账；max RSS≤2GiB且非单调；offered pps ±20%、captured>0且不高于 offered 的 101%；实际 queue capacity/occupancy 有界；write attempts>calls 证明真 retry。

只有默认 90s/50000pps 才 `overloadEligible=true`。`KUBECAP_E2E_PERF_OVERLOAD_DURATION/PPS` override 即使断言全过也 NOT VERIFIED。run.sh 最终 PASS 要求 acceptancePass=true、overloadEligible=true、overloadPass=true。performance regex 还匹配 `TestPerformanceOverloadDispositionRequiresDefaults` helper；它验证 wrapper 不会把 smoke/失败/nondefault 误报 PASS。

**Overload 没有 live recorder**；livePackets/live gaps/read errors 等零值不是 live-overload 证明。

## 19.12 Overload 最终精确实测与总运行

| Overload 项 | 最终值 |
| --- | ---: |
| 资格/结果 | `verificationStatus=PASS`、`overloadEligible=true`、`overloadPass=true`、errors=[] |
| requested duration/target | `1m30s` / 50,000pps |
| activeTraffic 合计 duration | **49.121659334s**；不是 requested/wall time |
| observed offered/captured/persisted pps | **46,560.82532653639 / 46,526.176659877405 / 45,928.334477871285** |
| totalReportedDrops | **31,069 = Agent queue 1,702 + ingest queue 260 + ingest write 29,107** |
| Agent other/rate/ring_buffer；ingest abandoned | 全 0 |
| outageDropDelta | **29,367** |
| ClickHouseAcceptedDelta | **2,256,076** |
| write calls/attempts/failures/retries | **1,022 / 1,030 / 10 / 8** |
| outage 新 write failures | **10** |
| max Server RSS / post-warmup monotonic | **272,343,040 bytes / false** |
| 两 Session 最大 queue depth | **1,762 / 1,850**；capacity 各 10000 |
| 恢复/对账 | 各查询到 10 包；API/UI/独立 counters 匹配 |
| memory/metric/session samples | 各 9 |

总运行退出 0，总耗时 **2041.572s**；Acceptance **1941.92s**，Overload **99.21s**。失败的 pre-cluster module-download setup attempt 不计入成功运行。较早 overload 数字不覆盖上表。

## 19.13 验证状态机、owner 与资源边界

```text
静态选择 -> 确认目标 tests 非空 -> 执行 -> 保存原始结果
  -> 任一失败/Skip/中断/非 qualifying override = NOT VERIFIED 或 FAIL，禁止推断 PASS
  -> CI 四 job 全绿 = 当前 SHA 的 CI PASS
  -> 独立默认 acceptance+overload = 该 Kind 环境性能 PASS
  -> kernel/Wireshark/uninstall/CA 等全部门另行执行后，才重新评审完整 A completion
```

CI owner 是 GitHub workflow；Kind harness owner 是 run.sh；testcontainer owner 是各 ClickHouse test；performance recorder owner 是对应 performance test；release owner 必须保存不可变证据映射。失败 Kind 保留供诊断，成功默认删除；CI 总是删除。resource gates 不是通用容量承诺，Server 单副本和 demo ClickHouse 都不是 HA 验证。

并发验证依赖 race、真实 mTLS、跨代 successor/predecessor 回归、浏览器 deferred promises 和 settled counters。性能采样有界不代表所有异步操作有全局 deadline；尤其 UI recovery 和 port-forward discovery 仍有限制。

## 19.14 需求覆盖矩阵

| 需求 | 主要验证 | 当前证据/缺口 |
| --- | --- | --- |
| R-01 安装/CLI/卸载 | CLI unit、Helm lint/render、Kind Helm/forwarding | CI 成功；真实 uninstall NOT VERIFIED。 |
| R-02 登录/session | Auth/API unit、Vitest、Playwright、HTTPS Kind | CI 成功；token 提前吊销语义仍是限制。 |
| R-03 Policy 管理 | policy validation/API/CLI unit、Playwright/Kind | CI 成功；UI 编辑/删除不存在。 |
| R-04 冲突/接管 | Policy/Session lifecycle unit、rollout | CI 成功。 |
| R-05 身份/代次/无双流 | Controller/coordinator/真实 mTLS unit、rollout/Agent restart Kind | CI 成功；干净 EOF unknown 语义仍有限制。 |
| R-06 双引擎/过滤/限速 | capture/libpcap/eBPF unit、Kind eBPF/libpcap/fallback | CI 成功；CIDR family 缺口与完整内核矩阵未消除。 |
| R-07 ingestion/损失 | ingester unit/race、ClickHouse outage Kind、overload | CI+最终 overload 成功。 |
| R-08 存储/查询 | Store unit、9 个真 ClickHouse scenarios | 当前 integration CI 成功；其他版本未验证。 |
| R-09 live/gap | Hub/API unit、Vitest、Playwright、Kind probe/acceptance | CI+最终 acceptance 成功，但 acceptance 的 gaps=0；小写 Vitest fixture、顶层 Server 单测和无 Ranges 的 Playwright legacy gap 不证明真实单代/多代 GapRange wire-to-recovery。COR-06 正确性缺口仍需修正和真实链路回归；overload 无 live。 |
| R-10 分析/导出 | decoder/reassembly/API/export unit、Vitest/Playwright、tcpdump Kind | CI 成功；Wireshark NOT VERIFIED。 |
| R-11 授权/脱敏 | Auth/redaction/API unit、Playwright、RBAC 用户 Kind | CI 成功。 |
| R-12 TLS/rotation | platformtls unit/mixed handshake、HTTPS Kind | CI 成功；真实 CA 滚动 NOT VERIFIED。 |
| R-13 运维信号 | 已接线 metrics、audit、readiness unit 和 Kind outage/recovery | CI 成功只覆盖执行路径；6 个指标名称未生产接线。 |
| R-14 性能/过载 | opt-in performance harness | 最终独立运行 PASS；当前 CI 不运行。 |

## 19.15 NOT VERIFIED 支持矩阵

| 项 | 当前状态 | 可接受证据 |
| --- | --- | --- |
| Linux 5.8 amd64 | **NOT VERIFIED / NOT EXECUTED** | 匹配真实 VM/bare metal、BTF、Agent eBPF + Kind capture。 |
| Linux 5.8 arm64 | **NOT VERIFIED / NOT EXECUTED** | 同上。 |
| Linux 5.15 amd64 | **NOT VERIFIED / NOT EXECUTED** | 同上。 |
| Linux 5.15 arm64 | **NOT VERIFIED / NOT EXECUTED** | 同上。 |
| Linux 6.1 amd64 | **NOT VERIFIED / NOT EXECUTED** | 同上。 |
| Linux 6.1 arm64 | **NOT VERIFIED / NOT EXECUTED** | 同上。 |
| Linux 6.6 amd64 | **NOT VERIFIED / NOT EXECUTED** | 同上。 |
| Linux 6.6 arm64 | **NOT VERIFIED / NOT EXECUTED** | 同上。 |
| Wireshark GUI/CLI | **NOT VERIFIED** | 真实打开正常/截断/含缺口说明语义的 PCAP，记录版本/命令；tcpdump 不替代。 |
| 真实集群 uninstall/PVC retention | **NOT VERIFIED** | 实际 release/CRD 删除、数据/PVC 保留与失败分支。 |
| 真实 CA rotation | **NOT VERIFIED** | stable→trust→leaves→stable 集群滚动与 old/new 混合握手。 |
| 其他 CNI/Ingress、privileged amd64、其他 kernels/build/platform | **NOT VERIFIED** | 各目标组合独立执行；6.8 arm64 Kind 不能外推。 |
| 完整子项目 A completion | **NOT VERIFIED** | 以下完成定义全部满足或明确缩小完成/支持声明。 |

Kernel procedure 必须拒绝 `no tests to run` 空通过；真实 Agent 测试包括 TestVethCapture/TestStaleFilterCleanup，Kind 选择现有 eBPF/libpcap tests。不要在共享生产主机开启特权测试。

## 19.16 Acceptance、完成定义与 release evidence 规则

当前结论是：**产品范围审查在 `7a69170` READY，当前 `3d9b72e` CI 四 job SUCCESS，最终默认 acceptance/overload 独立 Kind 实测 PASS；完整 A completion 仍 NOT VERIFIED。**

完整验收至少要逐项证明：

1. Helm/CLI 安装并连接 ClickHouse；两入口 loopback web；Token 登录并创建持续 Policy。
2. 默认 eBPF 与强制 libpcap 闭环、rollout 自动跟踪、live/协议树/hex/DNS/HTTP/Session 状态。
3. 单 Session PCAP 由 Wireshark 实际打开，缺口/截断可见；HTTPS Ingress 下 RBAC/namespace 隔离，无 viewpayload 不可 raw/export。
4. 八行 kernel matrix 逐行真实执行并保存结果，禁止空测试。
5. 真实 upgrade/uninstall/PVC retention 和 CA rotation 环境验证。
6. 修复或明确缩小 CIDR family、Session detail、deadline/EOF、GapRange JSON casing 等正确性边界；每项有针对回归，不能仅改文档。COR-06 不得只通过声明小写目标合同关闭。
7. 为 COR-06 增加真实 Server JSON→浏览器 recovery 测试，分别覆盖单代和多代 compacted gaps；legacy 无 Ranges 的 Playwright gap、小写合成 fixture 和零-gap acceptance 均不能替代。
8. 普通/race/vet、9 个 ClickHouse 场景、Web build/unit/Playwright、Kind functional/security、默认 acceptance/overload 都有对应源码 SHA 的成功证据。
9. 处理 RED fixture 或明确把它保持为非门禁可选项，但不得写“所有 Web tests PASS”。

Release evidence 规则：

- 每个结论绑定源码 SHA、完整命令、环境、开始/结束、原始输出和退出码；Skip/中断/override 不转 PASS。
- CI 使用当前 run URL 和四 job 结果；性能另存 acceptance/overload JSON 与 disposition，不冒充 CI。
- 非默认 smoke 与 acceptance 文件分离；wrapper 仅在 acceptancePass、overloadEligible、overloadPass 全 true 时 PASS。
- 性能采用同一次最终运行的全部数字，禁止挑选不同历史运行的更优值。
- 保存证据需持久、可审计且去敏；不上传 token、kubeconfig、私钥、PCAP payload。7 天 CI artifact 和本地 `/tmp` 不是长期发布证明。
- READY 只表示指定审查范围可合并，不能替代验收。改变行为后同步更新 as-built 文档和测试证据。

## 19.17 端到端证据示例与源码索引

一次合格 release 验证顺序应为：固定 SHA/镜像 digest与链接版本→跑 unit/race/vet→跑 9 个真 ClickHouse 场景→跑 Web unit/build/dist diff/Playwright→三节点 Kind functional/security→独立默认 acceptance+overload→逐行真实 kernel matrix→Wireshark/uninstall/CA 环境验证→去敏并归档→重新评审完整 A。任何缺失项保留 NOT VERIFIED，而不是由上一层的 PASS 继承。

一手来源：[CI](../../.github/workflows/ci.yml)、[Makefile](../../Makefile)、[ClickHouse integration](../../internal/storage/clickhouse/integration_test.go)、[Vitest 配置](../../web/vite.config.ts)、[Playwright 配置](../../web/playwright.config.ts)、[浏览器 specs](../../web/e2e/analyzer.spec.ts)、[RED fixture](../../web/src/api.test.mjs)、[Kind harness](../../tests/e2e/run.sh)、[Kind 说明](../../tests/e2e/README.md)、[功能测试](../../tests/e2e/rollout_test.go)、[性能测试](../../tests/e2e/performance_test.go)、[证据 helpers](../../tests/e2e/performance_evidence_test.go)、[kernel matrix](../../tests/e2e/kernel-matrix.md)、[最终审查](../../.superpowers/sdd/final-current-review.md)。
