# KubeCAP eBPF Capture Platform Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build subproject A: continuous Deployment/StatefulSet traffic capture using TC/eBPF with libpcap fallback, real-time ClickHouse-backed protocol analysis, Kubernetes Token authorization, a native Web analyzer, and PCAP export.

**Architecture:** A single-replica Server contains the CRD controller, ingestion, protocol parsing, API, and embedded React UI. A node DaemonSet runs the gRPC Agent; both capture engines emit the same `capture.Packet` stream. The Server persists normalized records in ClickHouse and broadcasts only successfully written batches.

**Tech Stack:** Go 1.24.0/toolchain go1.24.7, controller-runtime v0.22.1, cilium/ebpf v0.20.0, gopacket v1.1.19, ClickHouse Go client v2.40.3, gRPC v1.76.0, protobuf v1.36.10, React + TypeScript + Vite + Vitest + Playwright, Helm 3.

## Global Constraints

- Set the module path to `github.com/kubenetworks/kubecap`; do not retain `github.com/wencaiwule/kubecap`.
- Keep `go 1.24.0` and `toolchain go1.24.7`; do not select dependencies requiring Go 1.25 or 1.26.
- Pin `github.com/cilium/ebpf v0.20.0`, `github.com/ClickHouse/clickhouse-go/v2 v2.40.3`, `google.golang.org/grpc v1.76.0`, `google.golang.org/protobuf v1.36.10`, `github.com/testcontainers/testcontainers-go v0.39.0`, `github.com/vishvananda/netlink v1.3.1`, `github.com/gorilla/websocket v1.5.3`, and `helm.sh/helm/v3 v3.18.4`.
- Agent and Server run only on Linux and support amd64/arm64 images; CLI builds on macOS, Linux, and Windows.
- eBPF requires Linux 5.8+, BTF, CO-RE, amd64/arm64; generated BPF objects are committed and normal builds do not require Clang.
- eBPF `snapLen` is 64–2048. `snapLen=0`, values over 2048, non-default interfaces, and non-empty `bpfFilter` use libpcap only in `auto`; explicit `ebpf` rejects them.
- hostNetwork Pods return `Unsupported` in both modes.
- Default policy values: `captureMode=auto`, `interface=any`, `snapLen=2048`, `storeRaw=true`, `maxPacketsPerSecond=1000`, `maxBytesPerSecond=1048576`.
- Default queues/batches: 10000 packets per Session, Agent batch 256 packets or 10ms, ClickHouse batch 5000 records or 500ms.
- Default TCP reassembly limits: 1MiB per flow, 512MiB globally, two-minute idle expiry.
- Default retention: metadata/application messages seven days, raw packets 24 hours.
- Server is single-replica. Do not add a second database, NATS, cross-replica broadcasting, TLS plaintext probes, HTTP/2/gRPC dissection, or middleware dissectors.
- All packet queries and subscriptions are namespace-authorized on the Server. `viewtraffic` receives redacted details; raw bytes, full headers, full HTTP targets, and export require `viewpayload`.
- Never pass capture filters through a shell or concatenate user input into SQL.
- Every task follows TDD, runs its focused tests, then commits only the files belonging to that task.

---

## File Structure and Stable Interfaces

| Path | Responsibility |
| --- | --- |
| `internal/capture/` | Shared capture request, packet, statistics, validation, and mode selection |
| `api/kubecap/v1alpha1/` | CapturePolicy/CaptureSession Kubernetes types and generated deepcopy code |
| `api/agent/v1/` | Versioned Agent protobuf and generated gRPC bindings |
| `internal/agent/target/` | Container PID and host-side interface discovery |
| `internal/agent/libpcap/` | nsenter/tcpdump capture and PCAP conversion |
| `internal/agent/ebpf/` | BPF C program, generated objects, TC lifecycle, ring buffer dispatch |
| `internal/agent/rpc/` | Agent gRPC service, streaming, cancellation, and mTLS server setup |
| `internal/traffic/` | Server packet/message/storage models and session metadata |
| `internal/protocol/` | Base packet decoding, TCP reassembly, DNS and HTTP/1.1 messages |
| `internal/storage/clickhouse/` | Migrations, idempotent batches, queries, raw reads, and export coverage |
| `internal/ingest/` | Per-session queues, persistence-before-publish, and live subscriptions |
| `internal/controller/` | Workload resolution, Session reconciliation, Agent streaming, and generation changes |
| `internal/auth/` | TokenReview, opaque sessions, SubjectAccessReview, and redaction |
| `internal/serverapi/` | REST, WebSocket, static UI, and PCAP export handlers |
| `web/` | React login, policy creation, packet table, protocol tree, hex view, and live state |
| `charts/kubecap/` | CRDs, RBAC, Server, Agent, mTLS, NetworkPolicy, Ingress, and optional demo ClickHouse |
| `cmd/` | `kubecap`, `kubectl-cap`, `kubecap-server`, and `kubecap-agent` thin entrypoints |
| `tests/e2e/` | Kind, RBAC, rollout, fallback, export, Ingress, and performance verification |

The cross-task contracts are:

```go
// internal/capture
type Engine interface {
    Run(context.Context, Request, chan<- Event) error
}

// internal/storage/clickhouse implements this consumption contract.
type BatchWriter interface {
    WriteBatch(context.Context, []traffic.PacketRecord, []traffic.RawPacket, []traffic.ProtocolMessage) error
}

// internal/ingest
func (i *Ingester) RunSession(ctx context.Context, meta traffic.SessionMetadata, in <-chan capture.Packet) error
func (h *Hub) Subscribe(sessionID string, size int) (<-chan traffic.LiveEvent, func())

// internal/controller
type AgentClient interface {
    Capture(context.Context, string, capture.Request) (AgentStream, error)
}

// internal/auth
func (a *Authenticator) Login(context.Context, string) (string, Identity, error)
func (a *Authorizer) Allowed(context.Context, Identity, string, Verb) (bool, error)
```

---

### Task 1: Shared Capture Types, Validation, and Mode Selection

**Files:**
- Modify: `go.mod:1`
- Create: `internal/capture/types.go`
- Create: `internal/capture/mode.go`
- Test: `internal/capture/mode_test.go`

**Interfaces:**
- Consumes: no new packages.
- Produces: `Request`, `Packet`, `Event`, `Stats`, `Info`, `Engine`, `Capabilities`, `ValidateRequest`, and `SelectMode` for all capture implementations.

- [ ] **Step 1: Write failing validation and mode-selection tests**

```go
package capture

import "testing"

func TestSelectMode(t *testing.T) {
    tests := []struct {
        name string
        req  Request
        caps Capabilities
        want Mode
    }{
        {"default eBPF", validRequest(), Capabilities{EBPF: true, Libpcap: true}, ModeEBPF},
        {"fallback", validRequest(), Capabilities{Libpcap: true}, ModeLibpcap},
        {"BPF filter fallback", withBPF(validRequest()), Capabilities{EBPF: true, Libpcap: true}, ModeLibpcap},
        {"full packet fallback", withSnapLen(validRequest(), 0), Capabilities{EBPF: true, Libpcap: true}, ModeLibpcap},
    }
    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            got, err := SelectMode(tt.req, tt.caps)
            if err != nil || got != tt.want {
                t.Fatalf("SelectMode() = %q, %v; want %q", got, err, tt.want)
            }
        })
    }
}

func TestExplicitEBPFRejectsLibpcapOnlyOptions(t *testing.T) {
    req := withBPF(validRequest())
    req.Mode = ModeEBPF
    if _, err := SelectMode(req, Capabilities{EBPF: true, Libpcap: true}); err == nil {
        t.Fatal("expected validation error")
    }
}

func TestHostNetworkIsUnsupported(t *testing.T) {
    req := validRequest()
    if _, err := SelectMode(req, Capabilities{EBPF: true, Libpcap: true, HostNetwork: true}); err == nil {
        t.Fatal("expected hostNetwork error")
    }
}

func validRequest() Request {
    return Request{SessionID: "7d4ee1b7-19f2-4f0c-b4ce-77ad90b4a11c", Generation: 1,
        ContainerID: "containerd://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        Mode: ModeAuto, Interface: "any", SnapLen: 2048,
        MaxPacketsPerSecond: 1000, MaxBytesPerSecond: 1048576}
}
func withBPF(r Request) Request { r.BPFFilter = "tcp port 80"; return r }
func withSnapLen(r Request, n int) Request { r.SnapLen = n; return r }
```

- [ ] **Step 2: Run the test and confirm the missing-package failure**

Run: `go test ./internal/capture -run 'TestSelectMode|TestExplicitEBPF|TestHostNetwork' -v`
Expected: FAIL because `internal/capture` does not exist.

- [ ] **Step 3: Add the complete shared types**

```go
// internal/capture/types.go
package capture

import (
    "context"
    "time"
)

type Mode string
const (
    ModeAuto Mode = "auto"
    ModeEBPF Mode = "ebpf"
    ModeLibpcap Mode = "libpcap"
)

type Direction string
const (
    DirectionUnknown Direction = "unknown"
    DirectionIngress Direction = "ingress"
    DirectionEgress Direction = "egress"
)

type PortRange struct { First, Last uint16 }
type Filter struct {
    Protocols []string
    SourceCIDRs, DestinationCIDRs []string
    SourcePorts, DestinationPorts []PortRange
}

type Request struct {
    SessionID string
    Generation uint64
    PodUID, ContainerID string
    Mode Mode
    Interface string
    Filter Filter
    BPFFilter string
    SnapLen int
    MaxPacketsPerSecond, MaxBytesPerSecond uint64
    HostNetwork bool
    ConfigurationVersion string
    FallbackReason string // set by Composite only; never accepted from RPC callers

type Packet struct {
    SessionID string
    Generation, Sequence uint64
    Timestamp time.Time
    LinkType uint16
    Direction Direction
    OriginalLength uint32
    Data []byte
}

type Stats struct {
    Received, Sent, RateDropped, RingBufferDropped, QueueDropped uint64
}
type Info struct { Mode Mode; LinkType uint16; HostInterface string; FallbackReason string }
type HostInfo struct {
    Version, Node, Kernel, Architecture string
    BTF, EBPF, Libpcap bool
}
type Capabilities struct { EBPF, Libpcap, HostNetwork bool }
type CapabilityError struct { Err error }
func (e *CapabilityError) Error() string { return e.Err.Error() }
func (e *CapabilityError) Unwrap() error { return e.Err }
type Event struct { Info *Info; Packet *Packet; Stats *Stats }
type Engine interface { Run(context.Context, Request, chan<- Event) error }
```

```go
// internal/capture/mode.go
package capture

import (
    "fmt"
    "net/netip"
    "strings"
)

func ValidateRequest(r Request) error {
    if r.SessionID == "" || r.Generation == 0 || r.ContainerID == "" {
        return fmt.Errorf("session, generation and container are required")
    }
    if r.MaxPacketsPerSecond == 0 || r.MaxBytesPerSecond == 0 {
        return fmt.Errorf("packet and byte limits must be positive")
    }
    if r.SnapLen != 0 && r.SnapLen < 64 { return fmt.Errorf("snapLen must be 0 or at least 64") }
    lists := []int{len(r.Filter.Protocols), len(r.Filter.SourceCIDRs), len(r.Filter.DestinationCIDRs), len(r.Filter.SourcePorts), len(r.Filter.DestinationPorts)}
    for _, n := range lists { if n > 16 { return fmt.Errorf("filter lists are limited to 16 entries") } }
    for _, c := range append(append([]string{}, r.Filter.SourceCIDRs...), r.Filter.DestinationCIDRs...) {
        if _, err := netip.ParsePrefix(c); err != nil { return fmt.Errorf("invalid CIDR %q: %w", c, err) }
    }
    for _, p := range append(append([]PortRange{}, r.Filter.SourcePorts...), r.Filter.DestinationPorts...) {
        if p.First == 0 || p.First > p.Last { return fmt.Errorf("invalid port range %d-%d", p.First, p.Last) }
    }
    for _, p := range r.Filter.Protocols {
        switch strings.ToLower(p) { case "tcp", "udp", "icmp", "icmp6": default: return fmt.Errorf("unsupported protocol %q", p) }
    }
    return nil
}

func SelectMode(r Request, c Capabilities) (Mode, error) {
    if err := ValidateRequest(r); err != nil { return "", err }
    if r.HostNetwork || c.HostNetwork { return "", fmt.Errorf("hostNetwork Pods are unsupported") }
    libpcapOnly := r.BPFFilter != "" || r.SnapLen == 0 || r.SnapLen > 2048 || r.Interface != "any"
    if r.Mode == ModeEBPF && libpcapOnly { return "", fmt.Errorf("requested options require libpcap") }
    if r.Mode == ModeLibpcap || libpcapOnly {
        if !c.Libpcap { return "", fmt.Errorf("libpcap is unavailable") }
        return ModeLibpcap, nil
    }
    if r.Mode == ModeEBPF {
        if !c.EBPF { return "", fmt.Errorf("eBPF is unavailable") }
        return ModeEBPF, nil
    }
    if r.Mode != ModeAuto { return "", fmt.Errorf("invalid capture mode %q", r.Mode) }
    if c.EBPF { return ModeEBPF, nil }
    if c.Libpcap { return ModeLibpcap, nil }
    return "", fmt.Errorf("no capture engine is available")
}
```

- [ ] **Step 4: Correct the module path, pin dependencies, and run tests**

```bash
go mod edit -module=github.com/kubenetworks/kubecap
go get github.com/cilium/ebpf@v0.20.0 github.com/ClickHouse/clickhouse-go/v2@v2.40.3 google.golang.org/grpc@v1.76.0 google.golang.org/protobuf@v1.36.10
go test ./internal/capture -v
```

Expected: all Task 1 tests PASS; `go.mod` still declares Go 1.24.0.

- [ ] **Step 5: Commit**

```bash
git add go.mod go.sum internal/capture
git commit -m "feat: define shared capture contracts"
```

---

### Task 2: CapturePolicy and CaptureSession CRDs

**Files:**
- Create: `api/kubecap/v1alpha1/groupversion_info.go`
- Create: `api/kubecap/v1alpha1/capturepolicy_types.go`
- Create: `api/kubecap/v1alpha1/capturesession_types.go`
- Create: `api/kubecap/v1alpha1/defaults.go`
- Create: `api/kubecap/v1alpha1/zz_generated.deepcopy.go`
- Create: `charts/kubecap/crds/kubecap.io_capturepolicies.yaml`
- Create: `charts/kubecap/crds/kubecap.io_capturesessions.yaml`
- Test: `api/kubecap/v1alpha1/defaults_test.go`

**Interfaces:**
- Consumes: Task 1 field names and defaults.
- Produces: `SchemeGroupVersion`, `AddToScheme`, `CapturePolicy`, `CaptureSession`, `CapturePolicySpec.ApplyDefaults()`, and `CaptureSessionStatus`.

- [ ] **Step 1: Write failing defaulting tests**

```go
package v1alpha1

import "testing"

func TestPolicyDefaults(t *testing.T) {
    p := CapturePolicy{}
    p.Spec.ApplyDefaults()
    if p.Spec.CaptureMode != "auto" || p.Spec.Interface != "any" || p.Spec.SnapLen == nil || *p.Spec.SnapLen != 2048 || p.Spec.StoreRaw == nil || !*p.Spec.StoreRaw || p.Spec.MaxPacketsPerSecond != 1000 || p.Spec.MaxBytesPerSecond != 1048576 {
        t.Fatalf("unexpected defaults: %#v", p.Spec)
    }
}

func TestPolicyDefaultsPreserveFullPacketAndDisabledRaw(t *testing.T) {
    zero, disabled := 0, false
    p := CapturePolicy{Spec: CapturePolicySpec{SnapLen: &zero, StoreRaw: &disabled}}
    p.Spec.ApplyDefaults()
    if *p.Spec.SnapLen != 0 || *p.Spec.StoreRaw { t.Fatalf("explicit values were overwritten: %#v", p.Spec) }
}
```

- [ ] **Step 2: Verify failure**

Run: `go test ./api/kubecap/v1alpha1 -run TestPolicyDefaults -v`
Expected: FAIL because the package and `ApplyDefaults` do not exist.

- [ ] **Step 3: Define API types and defaults**

```go
// api/kubecap/v1alpha1/groupversion_info.go
package v1alpha1

import (
    "k8s.io/apimachinery/pkg/runtime/schema"
    "sigs.k8s.io/controller-runtime/pkg/scheme"
)

var SchemeGroupVersion = schema.GroupVersion{Group: "kubecap.io", Version: "v1alpha1"}
var SchemeBuilder = &scheme.Builder{GroupVersion: SchemeGroupVersion}
var AddToScheme = SchemeBuilder.AddToScheme
func Resource(resource string) schema.GroupResource { return SchemeGroupVersion.WithResource(resource).GroupResource() }
func init() { SchemeBuilder.Register(&CapturePolicy{}, &CapturePolicyList{}, &CaptureSession{}, &CaptureSessionList{}) }
```

```go
// api/kubecap/v1alpha1/capturepolicy_types.go
package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

type WorkloadRef struct {
    // +kubebuilder:validation:Enum=Deployment;StatefulSet
    Kind string `json:"kind"`
    Name string `json:"name"`
}
type PortRange struct { First uint16 `json:"first"`; Last uint16 `json:"last"` }
type FilterSpec struct {
    // +kubebuilder:validation:MaxItems=16
    Protocols []string `json:"protocols,omitempty"`
    // +kubebuilder:validation:MaxItems=16
    SourceCIDRs []string `json:"sourceCIDRs,omitempty"`
    // +kubebuilder:validation:MaxItems=16
    DestinationCIDRs []string `json:"destinationCIDRs,omitempty"`
    // +kubebuilder:validation:MaxItems=16
    SourcePorts []PortRange `json:"sourcePorts,omitempty"`
    // +kubebuilder:validation:MaxItems=16
    DestinationPorts []PortRange `json:"destinationPorts,omitempty"`
}
type CapturePolicySpec struct {
    WorkloadRef WorkloadRef `json:"workloadRef"`
    // +kubebuilder:validation:Enum=auto;ebpf;libpcap
    // +kubebuilder:default=auto
    CaptureMode string `json:"captureMode,omitempty"`
    // +kubebuilder:default=any
    Interface string `json:"interface,omitempty"`
    Filter FilterSpec `json:"filter,omitempty"`
    BPFFilter string `json:"bpfFilter,omitempty"`
    // +kubebuilder:default=2048
    // +kubebuilder:validation:XValidation:rule="self == 0 || self >= 64",message="snapLen must be 0 or at least 64"
    SnapLen *int `json:"snapLen,omitempty"`
    // +kubebuilder:default=true
    StoreRaw *bool `json:"storeRaw,omitempty"`
    // +kubebuilder:validation:Minimum=1
    // +kubebuilder:default=1000
    MaxPacketsPerSecond uint64 `json:"maxPacketsPerSecond,omitempty"`
    // +kubebuilder:validation:Minimum=1
    // +kubebuilder:default=1048576
    MaxBytesPerSecond uint64 `json:"maxBytesPerSecond,omitempty"`
}
type CapturePolicyStatus struct { Conditions []metav1.Condition `json:"conditions,omitempty"` }
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=kcap
type CapturePolicy struct { metav1.TypeMeta `json:",inline"`; metav1.ObjectMeta `json:"metadata,omitempty"`; Spec CapturePolicySpec `json:"spec"`; Status CapturePolicyStatus `json:"status,omitempty"` }
// +kubebuilder:object:root=true
type CapturePolicyList struct { metav1.TypeMeta `json:",inline"`; metav1.ListMeta `json:"metadata,omitempty"`; Items []CapturePolicy `json:"items"` }
```

```go
// api/kubecap/v1alpha1/capturesession_types.go
package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

type CaptureSessionSpec struct {
    PolicyRef string `json:"policyRef"`
    PodUID string `json:"podUID"`
    PodName string `json:"podName"`
    NodeName string `json:"nodeName"`
}
type CaptureSessionStatus struct {
    Phase string `json:"phase,omitempty"`
    SessionID string `json:"sessionID,omitempty"`
    AgentName string `json:"agentName,omitempty"`
    CaptureMode string `json:"captureMode,omitempty"`
    FallbackReason string `json:"fallbackReason,omitempty"`
    Generation uint64 `json:"generation,omitempty"`
    Received uint64 `json:"received,omitempty"`
    Written uint64 `json:"written,omitempty"`
    Dropped uint64 `json:"dropped,omitempty"`
    Conditions []metav1.Condition `json:"conditions,omitempty"`
}
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=kcs
type CaptureSession struct { metav1.TypeMeta `json:",inline"`; metav1.ObjectMeta `json:"metadata,omitempty"`; Spec CaptureSessionSpec `json:"spec"`; Status CaptureSessionStatus `json:"status,omitempty"` }
// +kubebuilder:object:root=true
type CaptureSessionList struct { metav1.TypeMeta `json:",inline"`; metav1.ListMeta `json:"metadata,omitempty"`; Items []CaptureSession `json:"items"` }
```

`SnapLen` and `StoreRaw` are pointers so explicit zero/false values survive defaulting. CRD default markers apply the same defaults for direct Kubernetes writes; generated deepcopy code must copy both pointer values.

```go
// api/kubecap/v1alpha1/defaults.go
package v1alpha1

func (s *CapturePolicySpec) ApplyDefaults() {
    if s.CaptureMode == "" { s.CaptureMode = "auto" }
    if s.Interface == "" { s.Interface = "any" }
    if s.SnapLen == nil { value := 2048; s.SnapLen = &value }
    if s.StoreRaw == nil { value := true; s.StoreRaw = &value }
    if s.MaxPacketsPerSecond == 0 { s.MaxPacketsPerSecond = 1000 }
    if s.MaxBytesPerSecond == 0 { s.MaxBytesPerSecond = 1048576 }
}
```


- [ ] **Step 4: Generate deepcopy/CRDs and run tests**

```bash
go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.19.0 object paths=./api/kubecap/v1alpha1
go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.19.0 crd paths=./api/kubecap/v1alpha1 output:crd:dir=charts/kubecap/crds
go test ./api/kubecap/v1alpha1 -v
```

Expected: PASS; generated CRDs are namespaced and contain status subresources and defaults.

- [ ] **Step 5: Commit**

```bash
git add api/kubecap charts/kubecap/crds
git commit -m "feat: add capture policy and session CRDs"
```

---

### Task 3: Versioned Agent gRPC API

**Files:**
- Create: `buf.yaml`
- Create: `buf.gen.yaml`
- Create: `api/agent/v1/agent.proto`
- Create: `api/agent/v1/agent.pb.go`
- Create: `api/agent/v1/agent_grpc.pb.go`
- Test: `internal/agent/rpc/proto_contract_test.go`

**Interfaces:**
- Consumes: Task 1 request/event semantics.
- Produces: `AgentClient`, `AgentServer`, `CaptureRequest`, `CaptureEvent`, `PacketEvent`, `Info`, and `Stats` protobuf types.

- [ ] **Step 1: Write a failing generated-contract test**

```go
package rpc

import (
    "testing"
    agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
)

func TestCaptureUsesServerStream(t *testing.T) {
    desc := agentv1.Agent_ServiceDesc.Streams[0]
    if desc.StreamName != "Capture" || !desc.ServerStreams || desc.ClientStreams {
        t.Fatalf("unexpected Capture stream descriptor: %#v", desc)
    }
}
```

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/agent/rpc -run TestCaptureUsesServerStream -v`
Expected: FAIL because generated Agent bindings are absent.

- [ ] **Step 3: Add the complete protobuf contract**

```proto
syntax = "proto3";
package kubecap.agent.v1;
option go_package = "github.com/kubenetworks/kubecap/api/agent/v1;agentv1";

service Agent {
  rpc GetInfo(GetInfoRequest) returns (GetInfoResponse);
  rpc Capture(CaptureRequest) returns (stream CaptureEvent);
}
message GetInfoRequest {}
message GetInfoResponse { string version = 1; string node = 2; string kernel = 3; string architecture = 4; bool btf = 5; bool ebpf = 6; bool libpcap = 7; }
message PortRange { uint32 first = 1; uint32 last = 2; }
message Filter {
  repeated string protocols = 1;
  repeated string source_cidrs = 2;
  repeated string destination_cidrs = 3;
  repeated PortRange source_ports = 4;
  repeated PortRange destination_ports = 5;
}
message CaptureRequest {
  string session_id = 1; uint64 generation = 2; string pod_uid = 3; string container_id = 4;
  string mode = 5; string interface = 6; Filter filter = 7; string bpf_filter = 8;
  uint32 snap_len = 9; uint64 max_packets_per_second = 10; uint64 max_bytes_per_second = 11;
  bool host_network = 12; string configuration_version = 13;
}
message PacketEvent {
  string session_id = 1; uint64 generation = 2; uint64 sequence = 3; int64 timestamp_ns = 4;
  uint32 link_type = 5; string direction = 6; uint32 original_length = 7; bytes captured_bytes = 8;
}
message Info { string mode = 1; uint32 link_type = 2; string host_interface = 3; string fallback_reason = 4; }
message Stats { uint64 received = 1; uint64 sent = 2; uint64 rate_dropped = 3; uint64 ring_buffer_dropped = 4; uint64 queue_dropped = 5; }
message PacketBatch { repeated PacketEvent packets = 1; }
message CaptureEvent { oneof payload { Info info = 1; PacketBatch batch = 2; Stats stats = 3; } }
```

Use pinned remote generators so generated output is reproducible:

```yaml
# buf.yaml
version: v2
modules:
  - path: api/agent/v1
deps: []
```
```yaml
# buf.gen.yaml
version: v2
plugins:
  - remote: buf.build/protocolbuffers/go:v1.36.10
    out: .
    opt: paths=source_relative
  - remote: buf.build/grpc/go:v1.5.1
    out: .
    opt: paths=source_relative
```

- [ ] **Step 4: Generate bindings and run the contract test**

```bash
go run github.com/bufbuild/buf/cmd/buf@v1.47.2 generate
go test ./internal/agent/rpc -run TestCaptureUsesServerStream -v
```

Expected: PASS; generated files are under `api/agent/v1` and no generator is needed for later `go build`.

- [ ] **Step 5: Commit**

```bash
git add buf.yaml buf.gen.yaml api/agent internal/agent/rpc/proto_contract_test.go go.mod go.sum
git commit -m "feat: add versioned agent gRPC API"
```

---

### Task 4: Container PID and Host Interface Discovery

**Files:**
- Create: `internal/agent/target/locator.go`
- Create: `internal/agent/target/netlink_parse.go`
- Test: `internal/agent/target/locator_test.go`
- Test: `internal/agent/target/netlink_parse_test.go`

**Interfaces:**
- Consumes: complete runtime-qualified container IDs from Task 1.
- Produces: `TargetLocator`, `Locator.FindPID`, `Locator.NetworkNamespace`, `Locator.HostInterface`, `ParseHostInterface`, and `HostInterface`.

- [ ] **Step 1: Write failing tests with a fake proc tree**

```go
package target

import (
    "os"
    "path/filepath"
    "testing"
)

const containerID = "containerd://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestFindPIDRequiresFullContainerID(t *testing.T) {
    root := t.TempDir()
    proc := filepath.Join(root, "42")
    if err := os.Mkdir(proc, 0o755); err != nil { t.Fatal(err) }
    text := "0::/kubepods/pod123/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
    if err := os.WriteFile(filepath.Join(proc, "cgroup"), []byte(text), 0o600); err != nil { t.Fatal(err) }
    l := Locator{ProcRoot: root}
    pid, err := l.FindPID(containerID)
    if err != nil || pid != 42 { t.Fatalf("FindPID() = %d, %v", pid, err) }
    if _, err := l.FindPID("containerd://0123456789abcdef"); err == nil { t.Fatal("accepted short ID") }
}

func TestParseHostInterface(t *testing.T) {
    got, err := ParseHostInterface("2: eth0@if17: <BROADCAST,MULTICAST,UP> mtu 1500\n")
    if err != nil || got.Name != "eth0" || got.PeerIfIndex != 17 { t.Fatalf("got %#v, %v", got, err) }
}
```

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/agent/target -v`
Expected: FAIL because Locator and parser are undefined.

- [ ] **Step 3: Implement exact-ID lookup and interface parsing**

```go
// internal/agent/target/locator.go
package target

import (
    "context"
    "fmt"
    "os"
    "path/filepath"
    "regexp"
    "strconv"
    "strings"
)

type TargetLocator interface {
    FindPID(string) (int, error)
    NetworkNamespace(int) string
    HostInterface(context.Context, int) (HostInterface, error)
}
type Locator struct { ProcRoot string }
var qualifiedID = regexp.MustCompile(`^[a-z0-9-]+://[a-f0-9]{64}$`)

func (l Locator) FindPID(qualified string) (int, error) {
    if !qualifiedID.MatchString(qualified) { return 0, fmt.Errorf("invalid runtime container ID") }
    id := strings.SplitN(qualified, "://", 2)[1]
    entries, err := os.ReadDir(l.ProcRoot)
    if err != nil { return 0, err }
    for _, entry := range entries {
        if !entry.IsDir() { continue }
        pid, err := strconv.Atoi(entry.Name()); if err != nil { continue }
        data, err := os.ReadFile(filepath.Join(l.ProcRoot, entry.Name(), "cgroup")); if err != nil { continue }
        for _, line := range strings.Split(string(data), "\n") {
            for _, part := range strings.Split(line, "/") {
                base := strings.TrimSuffix(part, ".scope")
                for _, prefix := range []string{"", "containerd-", "cri-containerd-", "crio-", "docker-"} {
                    if base == prefix+id { return pid, nil }
                }
            }
        }
    }
    return 0, fmt.Errorf("container %s not found", id)
}
func (l Locator) NetworkNamespace(pid int) string { return filepath.Join(l.ProcRoot, strconv.Itoa(pid), "ns", "net") }
```

```go
// internal/agent/target/netlink_parse.go
package target

import (
    "fmt"
    "regexp"
    "strconv"
    "strings"
)

type HostInterface struct { Name string; PeerIfIndex int }
var peerPattern = regexp.MustCompile(`^\\d+:\\s+([^:@]+)@if(\\d+):`)
func ParseHostInterface(line string) (HostInterface, error) {
    m := peerPattern.FindStringSubmatch(strings.TrimSpace(line))
    if len(m) != 3 { return HostInterface{}, fmt.Errorf("no host peer in %q", line) }
    n, err := strconv.Atoi(m[2]); if err != nil { return HostInterface{}, err }
    return HostInterface{Name: m[1], PeerIfIndex: n}, nil
}
```

`Locator.HostInterface(context.Context, int) (HostInterface, error)` runs `nsenter -t PID -n ip -o link show` through an injected command runner, selects the first non-loopback interface with a peer, and returns its host ifindex. It must not read interface data from the business container image.

- [ ] **Step 4: Run tests and static checks**

Run: `go test ./internal/agent/target -v && go vet ./internal/agent/target`
Expected: PASS; malformed IDs and missing peers return errors.

- [ ] **Step 5: Commit**

```bash
git add internal/agent/target
git commit -m "feat: locate container network interfaces"
```

---

### Task 5: libpcap Capture Engine

**Files:**
- Create: `internal/agent/libpcap/filter.go`
- Create: `internal/agent/libpcap/pcap.go`
- Create: `internal/agent/libpcap/engine.go`
- Test: `internal/agent/libpcap/filter_test.go`
- Test: `internal/agent/libpcap/pcap_test.go`
- Test: `internal/agent/libpcap/engine_test.go`

**Interfaces:**
- Consumes: Task 1 `capture.Engine` and Task 4 namespace path.
- Produces: `FilterToBPF`, `ReadPCAP`, and `New(locator target.TargetLocator) capture.Engine`.

- [ ] **Step 1: Write failing filter and PCAP conversion tests**

```go
package libpcap

import (
    "bytes"
    "testing"
    "time"
    "github.com/google/gopacket"
    "github.com/google/gopacket/layers"
    "github.com/google/gopacket/pcapgo"
    "github.com/kubenetworks/kubecap/internal/capture"
)

func TestFilterToBPF(t *testing.T) {
    f := capture.Filter{Protocols: []string{"tcp"}, DestinationPorts: []capture.PortRange{{First: 80, Last: 80}, {First: 8000, Last: 8001}}}
    got := FilterToBPF(f)
    want := "(tcp) and ((dst port 80) or (dst portrange 8000-8001))"
    if got != want { t.Fatalf("got %q want %q", got, want) }
}

func TestReadPCAP(t *testing.T) {
    var b bytes.Buffer
    w := pcapgo.NewWriter(&b)
    if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil { t.Fatal(err) }
    payload := []byte{0, 1, 2, 3}
    ci := gopacketCaptureInfo(time.Unix(12, 34), len(payload))
    if err := w.WritePacket(ci, payload); err != nil { t.Fatal(err) }
    var got []capture.Packet
    err := ReadPCAP(&b, "s", 2, func(p capture.Packet) error { got = append(got, p); return nil })
    if err != nil || len(got) != 1 || got[0].Sequence != 1 || got[0].Generation != 2 || got[0].Timestamp.UnixNano() != time.Unix(12, 34).UnixNano() {
        t.Fatalf("packets=%#v err=%v", got, err)
    }
}
```

Add this complete helper in `pcap_test.go`:

```go
func gopacketCaptureInfo(ts time.Time, n int) gopacket.CaptureInfo {
    return gopacket.CaptureInfo{Timestamp: ts, CaptureLength: n, Length: n}
}
```

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/agent/libpcap -v`
Expected: FAIL because filter and PCAP functions are undefined.

- [ ] **Step 3: Implement deterministic BPF conversion and PCAP reading**

```go
// internal/agent/libpcap/filter.go
package libpcap

import (
    "fmt"
    "strings"
    "github.com/kubenetworks/kubecap/internal/capture"
)

func FilterToBPF(f capture.Filter) string {
    groups := make([]string, 0, 5)
    if len(f.Protocols) > 0 {
        protocols := make([]string, len(f.Protocols)); for i, protocol := range f.Protocols { protocols[i] = strings.ToLower(protocol) }
        groups = append(groups, "("+strings.Join(protocols, " or ")+")")
    }
    groups = appendCIDR(groups, "src", f.SourceCIDRs)
    groups = appendCIDR(groups, "dst", f.DestinationCIDRs)
    groups = appendPorts(groups, "src", f.SourcePorts)
    groups = appendPorts(groups, "dst", f.DestinationPorts)
    return strings.Join(groups, " and ")
}
func appendCIDR(groups []string, direction string, values []string) []string {
    if len(values) == 0 { return groups }
    terms := make([]string, len(values)); for i, v := range values { terms[i] = direction+" net "+v }
    return append(groups, "("+strings.Join(terms, " or ")+")")
}
func appendPorts(groups []string, direction string, values []capture.PortRange) []string {
    if len(values) == 0 { return groups }
    terms := make([]string, len(values))
    for i, p := range values {
        if p.First == p.Last { terms[i] = fmt.Sprintf("%s port %d", direction, p.First) } else { terms[i] = fmt.Sprintf("%s portrange %d-%d", direction, p.First, p.Last) }
    }
    return append(groups, "("+strings.Join(terms, " or ")+")")
}
```

```go
// internal/agent/libpcap/pcap.go
package libpcap

import (
    "io"
    "github.com/google/gopacket/pcapgo"
    "github.com/kubenetworks/kubecap/internal/capture"
)

func ReadPCAP(r io.Reader, session string, generation uint64, emit func(capture.Packet) error) error {
    pr, err := pcapgo.NewReader(r); if err != nil { return err }
    var sequence uint64
    for {
        data, ci, err := pr.ReadPacketData(); if err == io.EOF { return nil }; if err != nil { return err }
        sequence++
        p := capture.Packet{SessionID: session, Generation: generation, Sequence: sequence, Timestamp: ci.Timestamp.UTC(), LinkType: uint16(pr.LinkType()), Direction: capture.DirectionUnknown, OriginalLength: uint32(ci.Length), Data: append([]byte(nil), data...)}
        if err := emit(p); err != nil { return err }
    }
}
```

`New` stores the locator. `Engine.Run` emits its initial `Info` with `FallbackReason: req.FallbackReason`, calls `FindPID(req.ContainerID)` and `NetworkNamespace(pid)` for every new generation, then builds `nsenter --net=<path> tcpdump -U --immediate-mode -i <interface> -s <snapLen> -w -` with `exec.CommandContext`, append either `FilterToBPF` or the original `bpfFilter` as one argument after `--`, emit `Info` first, bound stderr to 64KiB, close stdout on cancellation, and return non-nil on unexpected tcpdump exit. Tests must use a helper process emitting the Task 5 PCAP fixture and verify context cancellation calls process termination.

- [ ] **Step 4: Run focused tests**

Run: `go test ./internal/agent/libpcap -v`
Expected: filter, PCAP, helper-process, and cancellation tests PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/agent/libpcap
git commit -m "feat: add libpcap pod capture engine"
```

---

### Task 6: eBPF Packet Program and Kernel Filters

**Files:**
- Create: `internal/agent/ebpf/bpf/capture.c`
- Create: `internal/agent/ebpf/bpf/vmlinux.h`
- Create: `internal/agent/ebpf/generate.go`
- Create: `internal/agent/ebpf/config.go`
- Create: `internal/agent/ebpf/bpf_amd64.go`
- Create: `internal/agent/ebpf/bpf_arm64.go`
- Create: `internal/agent/ebpf/bpf_amd64.o`
- Create: `internal/agent/ebpf/bpf_arm64.o`
- Test: `internal/agent/ebpf/config_test.go`
- Test: `internal/agent/ebpf/capture_integration_test.go`

**Interfaces:**
- Consumes: Task 1 validated filters and rate limits.
- Produces: `configFromRequest`, generated `bpfObjects`, TC ingress/egress programs, and ring-buffer packet events.

- [ ] **Step 1: Write failing configuration and kernel-integration tests**

```go
package ebpf

import (
    "testing"
    "github.com/kubenetworks/kubecap/internal/capture"
)

func TestConfigFromRequest(t *testing.T) {
    req := capture.Request{Generation: 7, SnapLen: 128, MaxPacketsPerSecond: 100, MaxBytesPerSecond: 4096,
        Filter: capture.Filter{Protocols: []string{"tcp"}, DestinationPorts: []capture.PortRange{{First: 443, Last: 443}}}}
    cfg, err := configFromRequest(req)
    if err != nil { t.Fatal(err) }
    if cfg.Generation != 7 || cfg.SnapLen != 128 || cfg.PacketRate != 100 || cfg.ByteRate != 4096 || cfg.ProtocolMask != protocolTCP || cfg.DestinationPortCount != 1 {
        t.Fatalf("unexpected config: %#v", cfg)
    }
}
```

The Linux integration test is guarded by `KUBECAP_EBPF_TEST=1`; it creates a veth pair, loads the object, attaches both programs, sends IPv4 TCP/UDP fixtures, and asserts only configured protocols/ports arrive. It must also assert rate-drop and ring-buffer counters.

- [ ] **Step 2: Verify the unit failure**

Run: `go test ./internal/agent/ebpf -run TestConfigFromRequest -v`
Expected: FAIL because `configFromRequest` and its fields are undefined.

- [ ] **Step 3: Add bounded BPF data structures and capture program**

Include `vmlinux.h` first, then use Linux UAPI headers from `linux/bpf.h`, `bpf/bpf_helpers.h`, `linux/if_ether.h`, `linux/ip.h`, `linux/ipv6.h`, `linux/tcp.h`, `linux/udp.h`, and `linux/icmp.h`. Define exactly these shared values:

```c
#define MAX_FILTER_ITEMS 16
#define MAX_SNAP_LEN 2048
#define RINGBUF_BYTES (16 * 1024 * 1024)
#define PROTO_TCP 1
#define PROTO_UDP 2
#define PROTO_ICMP 4
#define PROTO_ICMP6 8

struct port_range { __u16 first; __u16 last; };
struct cidr { __u8 bits; __u8 addr[16]; };
struct session_config {
    __u8 session_id[16];
    __u64 generation;
    __u32 snap_len;
    __u64 packet_rate, byte_rate;
    __u64 last_ns, packet_tokens, byte_tokens;
    struct bpf_spin_lock lock;
    __u8 protocol_mask, source_cidr_count, destination_cidr_count, source_port_count, destination_port_count;
    struct cidr source_cidrs[MAX_FILTER_ITEMS], destination_cidrs[MAX_FILTER_ITEMS];
    struct port_range source_ports[MAX_FILTER_ITEMS], destination_ports[MAX_FILTER_ITEMS];
    __u64 accepted, rate_dropped, ringbuf_dropped;
};
struct packet_event {
    __u8 session_id[16];
    __u64 generation, mono_ns;
    __u32 ifindex, original_len, captured_len;
    __u8 direction;
    unsigned char data[];
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct session_config);
} sessions SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_BYTES);
} events SEC(".maps");
```

The bounded helpers and entrypoint are implemented as follows; `cfg` always points to the map value keyed by `skb->ifindex`:

```c
static __always_inline int cidr_contains(const struct cidr *c, const __u8 *addr, __u8 family) {
    __u8 max_bits = family == 4 ? 32 : 128;
    if (c->bits > max_bits) return 0;
#pragma unroll
    for (int i = 0; i < 16; i++) {
        if (i * 8 >= c->bits) return 1;
        __u8 remaining = c->bits - i * 8;
        __u8 mask = remaining >= 8 ? 0xff : (__u8)(0xff << (8 - remaining));
        if ((addr[i] & mask) != (c->addr[i] & mask)) return 0;
    }
    return 1;
}
static __always_inline int cidr_list_matches(const struct cidr *list, __u8 count, const __u8 *addr, __u8 family) {
    if (!count) return 1;
#pragma unroll
    for (int i = 0; i < MAX_FILTER_ITEMS; i++) {
        if (i >= count) break;
        if (cidr_contains(&list[i], addr, family)) return 1;
    }
    return 0;
}
static __always_inline int port_list_matches(const struct port_range *list, __u8 count, __u16 port) {
    if (!count) return 1;
#pragma unroll
    for (int i = 0; i < MAX_FILTER_ITEMS; i++) {
        if (i >= count) break;
        if (port >= list[i].first && port <= list[i].last) return 1;
    }
    return 0;
}
static __always_inline int packet_matches(struct __sk_buff *skb, struct session_config *cfg) {
    if (!cfg->protocol_mask && !cfg->source_cidr_count && !cfg->destination_cidr_count && !cfg->source_port_count && !cfg->destination_port_count) return 1;
    void *data = (void *)(long)skb->data;
    void *end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end) return 0;
    __u8 family = 0, protocol = 0, mask = 0;
    __u8 src[16] = {}, dst[16] = {};
    __u16 src_port = 0, dst_port = 0;
    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > end || ip->ihl < 5) return 0;
        if ((void *)ip + ip->ihl * 4 > end) return 0;
        family = 4; protocol = ip->protocol;
        __builtin_memcpy(src, &ip->saddr, 4); __builtin_memcpy(dst, &ip->daddr, 4);
        if (protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = (void *)ip + ip->ihl * 4;
            if ((void *)(tcp + 1) > end) return 0;
            src_port = bpf_ntohs(tcp->source); dst_port = bpf_ntohs(tcp->dest); mask = PROTO_TCP;
        } else if (protocol == IPPROTO_UDP) {
            struct udphdr *udp = (void *)ip + ip->ihl * 4;
            if ((void *)(udp + 1) > end) return 0;
            src_port = bpf_ntohs(udp->source); dst_port = bpf_ntohs(udp->dest); mask = PROTO_UDP;
        } else if (protocol == IPPROTO_ICMP) mask = PROTO_ICMP;
    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > end) return 0;
        family = 6; protocol = ip->nexthdr;
        __builtin_memcpy(src, &ip->saddr, 16); __builtin_memcpy(dst, &ip->daddr, 16);
        if (protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = (void *)(ip + 1);
            if ((void *)(tcp + 1) > end) return 0;
            src_port = bpf_ntohs(tcp->source); dst_port = bpf_ntohs(tcp->dest); mask = PROTO_TCP;
        } else if (protocol == IPPROTO_UDP) {
            struct udphdr *udp = (void *)(ip + 1);
            if ((void *)(udp + 1) > end) return 0;
            src_port = bpf_ntohs(udp->source); dst_port = bpf_ntohs(udp->dest); mask = PROTO_UDP;
        } else if (protocol == IPPROTO_ICMPV6) mask = PROTO_ICMP6;
    } else return 0;
    if (cfg->protocol_mask && !(cfg->protocol_mask & mask)) return 0;
    if (!cidr_list_matches(cfg->source_cidrs, cfg->source_cidr_count, src, family)) return 0;
    if (!cidr_list_matches(cfg->destination_cidrs, cfg->destination_cidr_count, dst, family)) return 0;
    if ((mask != PROTO_TCP && mask != PROTO_UDP) && (cfg->source_port_count || cfg->destination_port_count)) return 0;
    return port_list_matches(cfg->source_ports, cfg->source_port_count, src_port) &&
           port_list_matches(cfg->destination_ports, cfg->destination_port_count, dst_port);
}
static __always_inline int rate_allowed(struct session_config *cfg, __u32 bytes, __u64 now) {
    int allowed = 0;
    bpf_spin_lock(&cfg->lock);
    __u64 elapsed = now > cfg->last_ns ? now - cfg->last_ns : 0;
    if (elapsed >= 1000000000ULL) {
        cfg->packet_tokens = cfg->packet_rate; cfg->byte_tokens = cfg->byte_rate;
    } else {
        __u64 packets = cfg->packet_tokens + elapsed * cfg->packet_rate / 1000000000ULL;
        __u64 octets = cfg->byte_tokens + elapsed * cfg->byte_rate / 1000000000ULL;
        cfg->packet_tokens = packets > cfg->packet_rate ? cfg->packet_rate : packets;
        cfg->byte_tokens = octets > cfg->byte_rate ? cfg->byte_rate : octets;
    }
    cfg->last_ns = now;
    if (cfg->packet_tokens && cfg->byte_tokens >= bytes) {
        cfg->packet_tokens--; cfg->byte_tokens -= bytes; cfg->accepted++; allowed = 1;
    } else cfg->rate_dropped++;
    bpf_spin_unlock(&cfg->lock);
    return allowed;
}
static __always_inline int capture_skb(struct __sk_buff *skb, __u8 direction) {
    __u32 key = skb->ifindex;
    struct session_config *cfg = bpf_map_lookup_elem(&sessions, &key);
    if (!cfg || !packet_matches(skb, cfg)) return TC_ACT_OK;
    __u64 now = bpf_ktime_get_ns();
    if (!rate_allowed(cfg, skb->len, now)) return TC_ACT_OK;
    __u32 captured = skb->len < cfg->snap_len ? skb->len : cfg->snap_len;
    if (captured > MAX_SNAP_LEN) captured = MAX_SNAP_LEN;
    struct packet_event *event = bpf_ringbuf_reserve(&events, sizeof(*event) + captured, 0);
    if (!event) {
        bpf_spin_lock(&cfg->lock); cfg->ringbuf_dropped++; bpf_spin_unlock(&cfg->lock);
        return TC_ACT_OK;
    }
    __builtin_memcpy(event->session_id, cfg->session_id, 16);
    event->generation = cfg->generation; event->mono_ns = now; event->ifindex = key;
    event->original_len = skb->len; event->captured_len = captured; event->direction = direction;
    if (bpf_skb_load_bytes(skb, 0, event->data, captured) < 0) {
        bpf_ringbuf_discard(event, 0); return TC_ACT_OK;
    }
    bpf_ringbuf_submit(event, 0);
    return TC_ACT_OK;
}
SEC("tc/ingress") int capture_ingress(struct __sk_buff *skb) { return capture_skb(skb, 1); }
SEC("tc/egress") int capture_egress(struct __sk_buff *skb) { return capture_skb(skb, 2); }
char LICENSE[] SEC("license") = "GPL";
```

The integration test must cover non-IP traffic with an empty filter, IPv4/IPv6 CIDR mismatch, ICMP with a port filter, token refill, and malformed/truncated packets. `configFromRequest` validates the map value size and exact 16-byte Session UUID before loading the object.

`config.go` converts validated CIDRs to canonical 16-byte addresses/prefix bits, converts ports to network-independent host integers for the Go tests, initializes both token buckets to their one-second limits, and rejects unsupported protocols before object loading. `generate.go` contains:

```go
package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.20.0 -go-package ebpf -target amd64,arm64 -output-dir . bpf bpf/capture.c -- -Ibpf
```

This stem produces `bpfObjects`, `bpfCaptureIngress`, `bpfCaptureEgress`, and the four architecture-specific generated files listed above.

- [ ] **Step 4: Generate both architectures and run tests**

```bash
# Regeneration runs on a Linux host with bpftool, Clang and kernel BTF.
bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/agent/ebpf/bpf/vmlinux.h
go generate ./internal/agent/ebpf
go test ./internal/agent/ebpf -run TestConfigFromRequest -v
# On a privileged Linux test host only:
KUBECAP_EBPF_TEST=1 go test ./internal/agent/ebpf -run TestVethCapture -v
```

Expected: config unit test PASS on every OS; integration test skips without the environment variable and passes on the supported Linux test host.

- [ ] **Step 5: Commit**

```bash
git add internal/agent/ebpf
git commit -m "feat: add CO-RE eBPF packet capture"
```

---

### Task 7: eBPF TC Lifecycle and Ring Buffer Dispatch

**Files:**
- Create: `internal/agent/ebpf/manager_linux.go`
- Create: `internal/agent/ebpf/engine_linux.go`
- Create: `internal/agent/ebpf/manager_other.go`
- Create: `internal/agent/ebpf/clock.go`
- Create: `internal/agent/ebpf/registry.go`
- Test: `internal/agent/ebpf/manager_test.go`
- Test: `internal/agent/ebpf/clock_test.go`

**Interfaces:**
- Consumes: Task 6 objects/config and Task 4 host interface.
- Produces: `Manager.RunCapture`, `Manager.Close`, stale-filter cleanup, and monotonic-to-UTC conversion.

- [ ] **Step 1: Write failing clock and lifecycle tests**

```go
package ebpf

import (
    "testing"
    "time"
)

func TestClockConversion(t *testing.T) {
    c := NewClockConverter(1000, time.Unix(10, 500))
    got := c.WallTime(1500)
    if got.UnixNano() != time.Unix(10, 501).UnixNano() { t.Fatalf("got %v", got) }
}

func TestGenerationReplacesGeneration(t *testing.T) {
    r := NewGenerationRegistry()
    old := r.Replace("session", 2)
    if old != 0 || r.Replace("session", 3) != 2 { t.Fatal("generation replacement did not return old generation") }
}
```

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/agent/ebpf -run 'TestClock|TestGeneration' -v`
Expected: FAIL because converter and registry are undefined.

- [ ] **Step 3: Implement deterministic conversion and registry**

```go
// internal/agent/ebpf/clock.go
package ebpf

import "time"

type ClockConverter struct { mono uint64; wall time.Time }
func NewClockConverter(mono uint64, wall time.Time) ClockConverter { return ClockConverter{mono: mono, wall: wall} }
func (c ClockConverter) WallTime(mono uint64) time.Time {
    if mono >= c.mono { return c.wall.Add(time.Duration(mono-c.mono)).UTC() }
    return c.wall.Add(-time.Duration(c.mono-mono)).UTC()
}
```

```go
// internal/agent/ebpf/registry.go
package ebpf

import "sync"

type GenerationRegistry struct { mu sync.Mutex; generations map[string]uint64 }
func NewGenerationRegistry() *GenerationRegistry { return &GenerationRegistry{generations: map[string]uint64{}} }
func (r *GenerationRegistry) Replace(session string, next uint64) uint64 {
    r.mu.Lock(); defer r.mu.Unlock()
    old := r.generations[session]; r.generations[session] = next; return old
}
```

On Linux, `Manager` loads one collection, reads the shared ring buffer, dispatches by the 16-byte Session UUID, and attaches `bpfCaptureIngress`/`bpfCaptureEgress` using netlink clsact filters with a KubeCAP-specific name and allocated priority. Its exact capture method is:

```go
func (m *Manager) RunCapture(ctx context.Context, req capture.Request, hostIfIndex int, out chan<- capture.Event) error
func (m *Manager) Close() error
```

`RunCapture` registers the subscriber before attach, replaces any older generation, and defers filter/subscriber removal. `Close` closes programs, maps, and reader. Startup lists TC filters and removes only filters carrying KubeCAP's exact name/cookie.

`engine_linux.go` adapts this manager to `capture.Engine`: it locates the PID with `target.TargetLocator`, obtains `HostInterface`, and calls `RunCapture` with `PeerIfIndex`. A missing host interface returns `&capture.CapabilityError{Err: err}` before emitting any event so `auto` can choose libpcap without duplicate output. Runtime errors after attach are not capability errors and never trigger an automatic second capture.

`manager_other.go` returns a typed unsupported error on non-Linux builds. Add a fake ring-buffer test that injects events and proves packets go only to the matching Session.

- [ ] **Step 4: Run unit and Linux integration tests**

Run: `go get github.com/vishvananda/netlink@v1.3.1 && go test ./internal/agent/ebpf -v`
Expected: non-Linux tests PASS using the unsupported implementation; privileged Linux integration verifies attach, detach, and stale cleanup.

- [ ] **Step 5: Commit**

```bash
git add internal/agent/ebpf go.mod go.sum
git commit -m "feat: manage eBPF capture lifecycle"
```

---

### Task 8: Agent gRPC Streaming Service

**Files:**
- Create: `internal/agent/rpc/conversion.go`
- Create: `internal/agent/rpc/service.go`
- Create: `internal/agent/rpc/server.go`
- Create: `internal/agent/composite.go`
- Test: `internal/agent/rpc/service_test.go`
- Test: `internal/agent/rpc/conversion_test.go`

**Interfaces:**
- Consumes: Tasks 1, 3, 5, and 7.
- Produces: `Service`, `NewServer`, request/event conversion, cancellation, and mTLS serving.

- [ ] **Step 1: Write a failing bufconn streaming test**

```go
package rpc

import (
    "context"
    "testing"
    agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
    "github.com/kubenetworks/kubecap/internal/capture"
)

type fakeEngine struct{}
func (fakeEngine) Run(ctx context.Context, r capture.Request, out chan<- capture.Event) error {
    out <- capture.Event{Info: &capture.Info{Mode: capture.ModeLibpcap, LinkType: 1}}
    out <- capture.Event{Packet: &capture.Packet{SessionID: r.SessionID, Generation: r.Generation, Sequence: 1, Data: []byte{1, 2}}}
    <-ctx.Done()
    return ctx.Err()
}

func TestCaptureStreamsAndCancels(t *testing.T) {
    client, cleanup := newBufconnClient(t, Service{Engine: fakeEngine{}})
    defer cleanup()
    ctx, cancel := context.WithCancel(context.Background())
    stream, err := client.Capture(ctx, validProtoRequest())
    if err != nil { t.Fatal(err) }
    first, err := stream.Recv(); if err != nil || first.GetInfo() == nil { t.Fatalf("first=%v err=%v", first, err) }
    second, err := stream.Recv(); if err != nil || len(second.GetBatch().Packets) != 1 { t.Fatalf("second=%v err=%v", second, err) }
    cancel()
    if _, err := stream.Recv(); err == nil { t.Fatal("expected cancellation") }
}
```

`validProtoRequest` returns the valid Task 1 values converted to protobuf, and `newBufconnClient` starts a real gRPC Server over `bufconn` with cleanup.

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/agent/rpc -run TestCaptureStreamsAndCancels -v`
Expected: FAIL because Service and helpers are absent.

- [ ] **Step 3: Implement conversion and service streaming**

```go
// internal/agent/rpc/service.go
package rpc

import (
    "context"
    "fmt"
    "time"
    agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
    "github.com/kubenetworks/kubecap/internal/capture"
    "google.golang.org/grpc/codes"
    "google.golang.org/grpc/status"
)

type HostInfoProvider interface { HostInfo(context.Context) (capture.HostInfo, error) }
type Service struct {
    agentv1.UnimplementedAgentServer
    Engine capture.Engine
    Host HostInfoProvider
}
func (s *Service) GetInfo(ctx context.Context, _ *agentv1.GetInfoRequest) (*agentv1.GetInfoResponse, error) {
    info, err := s.Host.HostInfo(ctx)
    if err != nil { return nil, status.Error(codes.Unavailable, err.Error()) }
    return &agentv1.GetInfoResponse{Version: info.Version, Node: info.Node, Kernel: info.Kernel,
        Architecture: info.Architecture, Btf: info.BTF, Ebpf: info.EBPF, Libpcap: info.Libpcap}, nil
}
func (s *Service) Capture(req *agentv1.CaptureRequest, stream agentv1.Agent_CaptureServer) error {
    converted, err := RequestFromProto(req); if err != nil { return status.Error(codes.InvalidArgument, err.Error()) }
    events := make(chan capture.Event, 256)
    ctx, cancel := context.WithCancel(stream.Context()); defer cancel()
    done := make(chan error, 1)
    go func() { defer close(events); done <- s.Engine.Run(ctx, converted, events) }()
    batch := make([]*agentv1.PacketEvent, 0, 256)
    ticker := time.NewTicker(10 * time.Millisecond); defer ticker.Stop()
    flush := func() error {
        if len(batch) == 0 { return nil }
        err := stream.Send(&agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Batch{Batch: &agentv1.PacketBatch{Packets: batch}}})
        batch = make([]*agentv1.PacketEvent, 0, 256); return err
    }
    for {
        select {
        case <-ctx.Done(): flush(); <-done; return ctx.Err()
        case event, ok := <-events:
            if !ok {
                if err := flush(); err != nil { return err }
                err := <-done
                if err != nil && err != context.Canceled { return status.Error(codes.Internal, err.Error()) }
                return nil
            }
            switch {
            case event.Info != nil:
                if err := flush(); err != nil { return err }
                if err := stream.Send(&agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Info{Info: InfoToProto(*event.Info)}}); err != nil { return err }
            case event.Packet != nil:
                batch = append(batch, PacketToProto(*event.Packet)); if len(batch) == 256 { if err := flush(); err != nil { return err } }
            case event.Stats != nil:
                if err := flush(); err != nil { return err }
                if err := stream.Send(&agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Stats{Stats: StatsToProto(*event.Stats)}}); err != nil { return err }
            }
        case <-ticker.C:
            if err := flush(); err != nil { return err }
        }
    }
}
func RequestFromProto(p *agentv1.CaptureRequest) (capture.Request, error) {
    if p == nil { return capture.Request{}, fmt.Errorf("request is required") }
    r := capture.Request{SessionID: p.SessionId, Generation: p.Generation, PodUID: p.PodUid,
        ContainerID: p.ContainerId, Mode: capture.Mode(p.Mode), Interface: p.Interface,
        BPFFilter: p.BpfFilter, SnapLen: int(p.SnapLen), MaxPacketsPerSecond: p.MaxPacketsPerSecond,
        MaxBytesPerSecond: p.MaxBytesPerSecond, HostNetwork: p.HostNetwork, ConfigurationVersion: p.ConfigurationVersion}
    if f := p.Filter; f != nil {
        r.Filter.Protocols = append([]string(nil), f.Protocols...)
        r.Filter.SourceCIDRs = append([]string(nil), f.SourceCidrs...)
        r.Filter.DestinationCIDRs = append([]string(nil), f.DestinationCidrs...)
        var err error
        r.Filter.SourcePorts, err = portsFromProto(f.SourcePorts); if err != nil { return capture.Request{}, err }
        r.Filter.DestinationPorts, err = portsFromProto(f.DestinationPorts); if err != nil { return capture.Request{}, err }
    }
    return r, capture.ValidateRequest(r)
}
func portsFromProto(values []*agentv1.PortRange) ([]capture.PortRange, error) {
    result := make([]capture.PortRange, len(values))
    for i, p := range values {
        if p == nil || p.First == 0 || p.First > 65535 || p.Last > 65535 || p.First > p.Last {
            return nil, fmt.Errorf("invalid port range at index %d", i)
        }
        result[i] = capture.PortRange{First: uint16(p.First), Last: uint16(p.Last)}
    }
    return result, nil
}
```

Implement `PacketToProto`, `InfoToProto`, and `StatsToProto` as exhaustive field copies with no pointer aliasing of packet bytes. Add `Composite` in `internal/agent/composite.go`:

```go
package agent

import (
    "context"
    "errors"
    "github.com/kubenetworks/kubecap/internal/capture"
)

type Composite struct { EBPF, Libpcap capture.Engine; Capabilities capture.Capabilities }
func (c Composite) Run(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
    mode, err := capture.SelectMode(req, c.Capabilities); if err != nil { return err }
    if mode == capture.ModeEBPF {
        err = c.EBPF.Run(ctx, req, out)
        var capability *capture.CapabilityError
        if req.Mode == capture.ModeAuto && errors.As(err, &capability) && c.Capabilities.Libpcap {
            req.FallbackReason = capability.Error()
            return c.Libpcap.Run(ctx, req, out)
        }
        return err
    }
    return c.Libpcap.Run(ctx, req, out)
}
```

libpcap 的 `Engine.Run` 在首个 `Info` 中复制 `req.FallbackReason`；RPC 请求转换永远不设置该字段，因此调用方不能伪造回退原因。

`NewServer` loads CA/client/server certificates, requires and verifies client certificates using the fixed Server URI SAN, and registers `Service`.

- [ ] **Step 4: Run streaming, conversion, and mTLS tests**

Run: `go test ./internal/agent/rpc -v`
Expected: PASS for stream ordering, batching, cancellation, malformed requests, and rejected wrong-URI client certificates.

- [ ] **Step 5: Commit**

```bash
git add internal/agent
git commit -m "feat: stream agent captures over gRPC"
```

---

### Task 9: Traffic Models and Base Protocol Decoder

**Files:**
- Create: `internal/traffic/types.go`
- Create: `internal/protocol/decode.go`
- Test: `internal/protocol/decode_test.go`

**Interfaces:**
- Consumes: Task 1 packets.
- Produces: `SessionMetadata`, `PacketKey`, `PacketRecord`, `RawPacket`, `ProtocolMessage`, and `DecodePacket`.

- [ ] **Step 1: Write a failing Ethernet/IPv4/TCP golden test**

```go
package protocol

import (
    "testing"
    "time"
    "github.com/google/gopacket"
    "github.com/google/gopacket/layers"
    "github.com/kubenetworks/kubecap/internal/capture"
    "github.com/kubenetworks/kubecap/internal/traffic"
)

func TestDecodePacket(t *testing.T) {
    eth := layers.Ethernet{SrcMAC: []byte{0,1,2,3,4,5}, DstMAC: []byte{6,7,8,9,10,11}, EthernetType: layers.EthernetTypeIPv4}
    ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{10,0,0,1}, DstIP: []byte{10,0,0,2}}
    tcp := layers.TCP{SrcPort: 12345, DstPort: 80, SYN: true, Window: 65535}
    if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil { t.Fatal(err) }
    buf := gopacket.NewSerializeBuffer()
    if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp); err != nil { t.Fatal(err) }
    p := capture.Packet{SessionID: "s", Generation: 1, Sequence: 9, Timestamp: time.Unix(1, 2).UTC(), LinkType: 1, OriginalLength: uint32(len(buf.Bytes())), Data: buf.Bytes()}
    got := DecodePacket(p, traffic.SessionMetadata{Namespace: "shop", PodName: "web-0"})
    if got.SrcIP != "10.0.0.1" || got.DstPort == nil || *got.DstPort != 80 || got.TransportProtocol != "TCP" || got.Key.Sequence != 9 {
        t.Fatalf("unexpected record: %#v", got)
    }
}
```

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/protocol -run TestDecodePacket -v`
Expected: FAIL because models and decoder are undefined.

- [ ] **Step 3: Add stable models and decoder**

```go
// internal/traffic/types.go
package traffic

import "time"

type PacketKey struct { SessionID string; Generation, Sequence uint64 }
type SessionMetadata struct { SessionID, Namespace, WorkloadKind, WorkloadName, PodName, PodUID, NodeName string }
type PacketRecord struct {
    Key PacketKey
    Metadata SessionMetadata
    Timestamp time.Time
    LinkType uint16
    Direction string
    OriginalLength, CapturedLength uint32
    IPVersion uint8
    SrcIP, DstIP string
    SrcPort, DstPort *uint16
    TransportProtocol string
    TCPFlags *uint16
    Layers []string
    Summary, DetailsJSON, ParseError string
}
type RawPacket struct { Key PacketKey; Timestamp time.Time; LinkType uint16; Data []byte }
type Gap struct { SessionID string; LastSequence uint64 }
type LiveEvent struct { Packet *PacketRecord; Gap *Gap }
type ProtocolMessage struct {
    Key PacketKey
    Timestamp time.Time
    FlowID uint64
    MessageSequence uint64
    Protocol, Direction string
    RequestMessageSequence *uint64
    Method, Target string
    HTTPStatus *uint16
    DNSQuery, DNSType, DNSResponseCode string
    Latency time.Duration
    DetailsJSON string
    PacketSequences []uint64
}
```

`DecodePacket` uses `gopacket.NewPacket` with `layers.LayerTypeEthernet` for link type 1 and `layers.LayerTypeLinuxSLL` for Linux cooked capture. It populates normalized addresses, ports, TCP flags, layer names, and a summary that never includes HTTP targets or header values. Malformed packets return a record with `ParseError` instead of being dropped.

- [ ] **Step 4: Run golden tests**

Run: `go test ./internal/protocol -run TestDecodePacket -v`
Expected: PASS for Ethernet; add and pass IPv6, UDP, ICMP, Linux SLL, and malformed-input cases before committing.

- [ ] **Step 5: Commit**

```bash
git add internal/traffic internal/protocol
git commit -m "feat: decode normalized network packets"
```

---

### Task 10: Bounded TCP Reassembly, DNS, and HTTP/1.1 Messages

**Files:**
- Create: `internal/protocol/reassembly.go`
- Create: `internal/protocol/dns.go`
- Create: `internal/protocol/http1.go`
- Test: `internal/protocol/reassembly_test.go`
- Test: `internal/protocol/dns_test.go`
- Test: `internal/protocol/http1_test.go`

**Interfaces:**
- Consumes: Task 9 records and raw packets.
- Produces: `Reassembler.Accept`, `ParseDNS`, `ParseHTTP1`, stable flow/message IDs, and packet-sequence associations.

- [ ] **Step 1: Write failing out-of-order and HTTP request/response tests**

```go
package protocol

import (
    "bytes"
    "testing"
)

func TestHTTP1OutOfOrder(t *testing.T) {
    r := NewReassembler(1024, 1024*1024)
    first := []byte("GET /healthz HTTP/1.1\r\nHost: example\r\n\r\n")
    if msgs := r.Accept(1, 10, first[10:], 9, false); len(msgs) != 0 { t.Fatalf("unexpected partial messages: %v", msgs) }
    msgs := r.Accept(1, 0, first[:10], 8, false)
    if len(msgs) != 1 || !bytes.Contains(msgs[0].RedactedDetailsJSON, []byte("healthz")) { t.Fatalf("messages=%#v", msgs) }
}

func TestHTTP1RedactsTargetInSummary(t *testing.T) {
    msg, err := ParseHTTP1([]byte("GET /login?token=secret HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n"))
    if err != nil { t.Fatal(err) }
    if msg.Summary != "GET /login" { t.Fatalf("unsafe summary %q", msg.Summary) }
    if msg.RedactedDetailsJSON == msg.FullDetailsJSON { t.Fatal("redacted and full details must differ") }
}
```

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/protocol -run 'TestHTTP1|TestDNS' -v`
Expected: FAIL because reassembly and application parsers are undefined.

- [ ] **Step 3: Implement bounded stream parsing**

Define this API exactly:

```go
type ApplicationMessage struct {
    Protocol string
    Summary string
    RedactedDetailsJSON []byte
    FullDetailsJSON []byte
    PacketSequences []uint64
}
type flowState struct {
    nextSequence uint32
    pending map[uint32][]byte
    buffered int
    lastPacketSequence uint64
    disabled bool
}
type Reassembler struct { mu sync.Mutex; perFlow, global, used int; flows map[uint64]*flowState }
func NewReassembler(perFlow, global int) *Reassembler {
    return &Reassembler{perFlow: perFlow, global: global, flows: make(map[uint64]*flowState)}
}
func (r *Reassembler) Accept(flowID uint64, tcpSequence uint32, data []byte, packetSequence uint64, fin bool) []ApplicationMessage
```

Use gopacket `tcpassembly` semantics or an equivalent ordered-gap buffer. `Accept` handles retransmitted bytes without duplicating them, FIN, two-minute idle expiry, 1MiB flow cap, and 512MiB global cap in production constructors. A flow exceeding a cap disables application parsing for that flow while packet decoding continues.

`ParseDNS(data []byte, tcp bool) (ApplicationMessage, error)` handles UDP DNS and the two-byte length prefix for TCP DNS, correlates query/response by transaction ID and flow, and includes answer fields. `ParseHTTP1` uses `http.ReadRequest`/`http.ReadResponse` with `bufio.Reader`, supports Content-Length and chunked framing, strips query strings and sensitive headers from redacted details, and correlates responses to the previous unanswered request on that flow.

- [ ] **Step 4: Run parser and resource-limit tests**

Run: `go test ./internal/protocol -v`
Expected: PASS for out-of-order TCP, retransmission, FIN, UDP/TCP DNS, HTTP request/response, chunked bodies, redaction, and memory caps.

- [ ] **Step 5: Commit**

```bash
git add internal/protocol
git commit -m "feat: parse DNS and HTTP over bounded TCP streams"
```

---

### Task 11: ClickHouse Schema, Batch Writes, Queries, and Raw Reads

**Files:**
- Create: `internal/storage/clickhouse/schema.sql`
- Create: `internal/storage/clickhouse/store.go`
- Create: `internal/storage/clickhouse/query.go`
- Create: `internal/storage/clickhouse/integration_test.go`

**Interfaces:**
- Consumes: Task 9 models.
- Produces: `Open`, `Migrate`, `WriteBatch`, `QueryPackets`, `ReadRawPacket`, `StreamRaw`, `ExportCoverage`, and `PacketFilter`.

- [ ] **Step 1: Write a failing real-ClickHouse integration test**

```go
//go:build integration

package clickhouse

import (
    "context"
    "net"
    "testing"
    "time"
    "github.com/kubenetworks/kubecap/internal/traffic"
    "github.com/testcontainers/testcontainers-go"
    "github.com/testcontainers/testcontainers-go/wait"
)

func TestBatchRoundTripAndCoverage(t *testing.T) {
    ctx := context.Background()
    store := openTestStore(t)
    defer store.Close()
    key := traffic.PacketKey{SessionID: "3fa7f7a2-82c1-4b50-a2f1-c1266ec08e3a", Generation: 1, Sequence: 1}
    record := traffic.PacketRecord{Key: key, Metadata: traffic.SessionMetadata{SessionID: key.SessionID, Namespace: "shop"}, Timestamp: time.Now().UTC(), Summary: "TCP"}
    if err := store.WriteBatch(ctx, []traffic.PacketRecord{record}, []traffic.RawPacket{{Key: key, Timestamp: record.Timestamp, LinkType: 1, Data: []byte{1,2}}}, nil); err != nil { t.Fatal(err) }
    if err := store.WriteBatch(ctx, []traffic.PacketRecord{record}, []traffic.RawPacket{{Key: key, Timestamp: record.Timestamp, LinkType: 1, Data: []byte{1,2}}}, nil); err != nil { t.Fatal(err) }
    got, err := store.QueryPackets(ctx, PacketFilter{Namespace: "shop", Limit: 10})
    if err != nil || len(got) != 1 { t.Fatalf("got %d, %v", len(got), err) }
    raw, err := store.ReadRawPacket(ctx, key); if err != nil || len(raw.Data) != 2 { t.Fatalf("raw=%v err=%v", raw, err) }
}
```

The testcontainer helper is:

```go
func openTestStore(t *testing.T) *Store {
    t.Helper()
    ctx := context.Background()
    container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
        ContainerRequest: testcontainers.ContainerRequest{
            Image: "clickhouse/clickhouse-server:25.8",
            ExposedPorts: []string{"9000/tcp"},
            WaitingFor: wait.ForListeningPort("9000/tcp").WithStartupTimeout(60 * time.Second),
        }, Started: true,
    })
    if err != nil { t.Fatal(err) }
    t.Cleanup(func() { _ = container.Terminate(ctx) })
    host, err := container.Host(ctx); if err != nil { t.Fatal(err) }
    port, err := container.MappedPort(ctx, "9000"); if err != nil { t.Fatal(err) }
    store, err := Open(Config{Address: net.JoinHostPort(host, port.Port()), Database: "default", Username: "default"})
    if err != nil { t.Fatal(err) }
    if err := store.Migrate(ctx, 7*24*time.Hour, 24*time.Hour); err != nil { t.Fatal(err) }
    return store
}
```

- [ ] **Step 2: Verify integration failure**

Run: `go test -tags=integration ./internal/storage/clickhouse -run TestBatchRoundTripAndCoverage -v`
Expected: FAIL because Store and schema do not exist.

- [ ] **Step 3: Add schema and parameterized store methods**

Create `packets`, `packet_payloads`, and `protocol_messages` as daily-partitioned `ReplacingMergeTree` tables. Use `DateTime64(9, 'UTC')`, the exact Task 9 field names, and these unique keys:

```sql
CREATE TABLE IF NOT EXISTS packets (
    eventTime DateTime64(9, 'UTC'),
    eventDate Date MATERIALIZED toDate(eventTime),
    sessionID UUID,
    generation UInt64,
    sequence UInt64,
    namespace LowCardinality(String),
    workloadKind LowCardinality(String),
    workloadName LowCardinality(String),
    podName String,
    podUID String,
    nodeName LowCardinality(String),
    linkType UInt16,
    direction LowCardinality(String),
    originalLength UInt32,
    capturedLength UInt32,
    ipVersion UInt8,
    srcIP String,
    dstIP String,
    srcPort Nullable(UInt16),
    dstPort Nullable(UInt16),
    transportProtocol LowCardinality(String),
    tcpFlags Nullable(UInt16),
    layers Array(String),
    summary String,
    detailsJSON String,
    parseError String
) ENGINE = ReplacingMergeTree
PARTITION BY eventDate
ORDER BY (sessionID, generation, sequence)
TTL eventDate + INTERVAL 168 HOUR DELETE;

CREATE TABLE IF NOT EXISTS packet_payloads (
    eventTime DateTime64(9, 'UTC'),
    eventDate Date MATERIALIZED toDate(eventTime),
    sessionID UUID,
    generation UInt64,
    sequence UInt64,
    linkType UInt16,
    rawPacket String
) ENGINE = ReplacingMergeTree
PARTITION BY eventDate
ORDER BY (sessionID, generation, sequence)
TTL eventDate + INTERVAL 24 HOUR DELETE;

CREATE TABLE IF NOT EXISTS protocol_messages (
    messageTimestamp DateTime64(9, 'UTC'),
    eventDate Date MATERIALIZED toDate(messageTimestamp),
    sessionID UUID,
    generation UInt64,
    sequence UInt64,
    flowID UInt64,
    messageSequence UInt64,
    protocol LowCardinality(String),
    direction LowCardinality(String),
    requestMessageSequence Nullable(UInt64),
    method LowCardinality(String),
    target String,
    httpStatus Nullable(UInt16),
    dnsQuery String,
    dnsType LowCardinality(String),
    dnsResponseCode LowCardinality(String),
    latencyNs UInt64,
    detailsJSON String,
    packetSequences Array(UInt64)
) ENGINE = ReplacingMergeTree
PARTITION BY eventDate
ORDER BY (sessionID, generation, flowID, messageSequence)
TTL eventDate + INTERVAL 168 HOUR DELETE;
```

`Migrate` recreates the TTL interval using only validated configuration hours; the displayed 168/24 values are the defaults.

`Open` and migration use these exact public shapes:

```go
type Config struct { Address, Database, Username, Password string }
type Store struct { conn driver.Conn }
func Open(config Config) (*Store, error)
func (s *Store) Migrate(ctx context.Context, metadataTTL, rawTTL time.Duration) error
func (s *Store) Close() error
func (s *Store) StreamRaw(ctx context.Context, filter PacketFilter, emit func(traffic.RawPacket) error) error
```

`Migrate` converts durations to whole hours, rejects non-positive or non-integral-hour values, and interpolates only those validated integers into DDL. For existing tables it issues `ALTER TABLE ... MODIFY TTL` with the validated values so Helm retention changes take effect. Connection credentials come from Secret-backed configuration and are never logged.

`WriteBatch` returns an error on failure, uses native-column batches, retries transient errors with the same keys and bounded exponential backoff, and updates accepted-record metrics after success. `PacketFilter` contains namespace, optional Session/workload/Pod/protocol/IP/ports, required/defaulted time range, cursor, and `Limit` clamped to 1–1000. `QueryPackets` uses query parameters, deterministic `(eventTime, sessionID, generation, sequence)` ordering, and deterministic duplicate removal.

`ExportCoverage` returns total, missing, truncated, link types, and min/max time for one Session/time range/generation. `ReadRawPacket` returns one raw packet by key; the export handler uses a separate ordered row stream for multi-packet output. Add a migration test asserting all TTL expressions, TTL updates, and order keys.

- [ ] **Step 4: Run integration and race tests**

```bash
go get github.com/testcontainers/testcontainers-go@v0.39.0
go test -tags=integration ./internal/storage/clickhouse -v
go test -race ./internal/storage/clickhouse
```

Expected: integration PASS against pinned ClickHouse; non-integration unit tests PASS without Docker.

- [ ] **Step 5: Commit**

```bash
git add internal/storage go.mod go.sum
git commit -m "feat: persist traffic in ClickHouse"
```

---

### Task 12: Ingestion Queues and Live Subscription Hub

**Files:**
- Create: `internal/ingest/ingester.go`
- Create: `internal/ingest/hub.go`
- Create: `internal/ingest/ingester_test.go`
- Create: `internal/ingest/hub_test.go`

**Interfaces:**
- Consumes: Tasks 1, 9, 10, and 11.
- Produces: `Ingester.RunSession`, `Hub.Subscribe`, `Hub.Publish`, gap notifications, and ingestion counters.

- [ ] **Step 1: Write failing persistence-before-publish and backpressure tests**

```go
package ingest

import (
    "context"
    "testing"
    "github.com/kubenetworks/kubecap/internal/capture"
    "github.com/kubenetworks/kubecap/internal/traffic"
)

type recordingWriter struct{ called bool }
func (w *recordingWriter) WriteBatch(context.Context, []traffic.PacketRecord, []traffic.RawPacket, []traffic.ProtocolMessage) error { w.called = true; return nil }

func TestPublishAfterWrite(t *testing.T) {
    w := &recordingWriter{}
    h := NewHub(1)
    packets, cancel := h.Subscribe("s", 1); defer cancel()
    i := NewIngester(w, h, Config{QueueSize: 1, BatchSize: 1, BatchInterval: timeMillisecond})
    input := make(chan capture.Packet, 1)
    input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: 1, LinkType: 1, Data: minimalEthernetFrame()}
    close(input)
    if err := i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input); err != nil { t.Fatal(err) }
    if !w.called { t.Fatal("store was not called") }
    select { case <-packets: default: t.Fatal("packet was not published after write") }
}
```

Define `timeMillisecond` as `time.Millisecond` in the test and `minimalEthernetFrame` using the Task 9 serializer. Add a fake writer that records call order and a failing writer proving nothing is broadcast on persistence failure.

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/ingest -v`
Expected: FAIL because Ingester, Hub, and Config are undefined.

- [ ] **Step 3: Implement bounded ingestion and subscriptions**

```go
// internal/ingest/ingester.go
package ingest

import (
    "context"
    "time"
    "github.com/kubenetworks/kubecap/internal/capture"
    "github.com/kubenetworks/kubecap/internal/traffic"
)

type BatchWriter interface { WriteBatch(context.Context, []traffic.PacketRecord, []traffic.RawPacket, []traffic.ProtocolMessage) error }
type Config struct { QueueSize, BatchSize int; BatchInterval time.Duration }
type Ingester struct { writer BatchWriter; hub *Hub; config Config }
func NewIngester(w BatchWriter, h *Hub, c Config) *Ingester { return &Ingester{writer: w, hub: h, config: c} }
func (i *Ingester) RunSession(ctx context.Context, meta traffic.SessionMetadata, in <-chan capture.Packet) error {
    queue := make(chan capture.Packet, i.config.QueueSize)
    go func() {
        defer close(queue)
        for {
            select {
            case <-ctx.Done(): return
            case p, ok := <-in:
                if !ok { return }
                select { case queue <- p: default: i.recordQueueDrop(meta.SessionID) }
            }
        }
    }()
    return i.consumeBatches(ctx, meta, queue)
}
```

Implement `consumeBatches`, `recordQueueDrop`, and counters in the same file. The consumer decodes packets, runs application parsers, writes raw/metadata/message batches, and only then calls `Hub.Publish`. The input pump and consumer lifecycle must not deadlock when input closes or context is cancelled; add tests for both.

`NewHub(maxClients int)` bounds client registrations per Server. `Hub.Subscribe` returns `<-chan traffic.LiveEvent` with bounded per-client channels and unsubscribe cleanup. Slow subscribers receive a `LiveEvent` whose `Gap` contains `SessionID: sessionID` and `LastSequence: lastSequence` rather than blocking ingestion. `Hub` is safe under concurrent subscribe/publish/unsubscribe.

- [ ] **Step 4: Run tests with the race detector**

Run: `go test -race ./internal/ingest -v`
Expected: PASS with no goroutine leak or data race.

- [ ] **Step 5: Commit**

```bash
git add internal/ingest
git commit -m "feat: ingest packets with bounded live delivery"
```

---

### Task 13: Workload Controller and Agent Client

**Files:**
- Create: `internal/controller/conversion.go`
- Create: `internal/controller/agent_client.go`
- Create: `internal/controller/session_controller.go`
- Create: `internal/controller/policy_controller.go`
- Test: `internal/controller/conversion_test.go`
- Test: `internal/controller/session_controller_test.go`

**Interfaces:**
- Consumes: Tasks 2, 3, 8, and 12.
- Produces: `AgentClient`, `AgentStream`, `ToCaptureRequest`, policy/session reconciliation, generation rollover, and workload owner resolution.

- [ ] **Step 1: Write failing owner-resolution and generation tests**

```go
package controller

import (
    "testing"
    kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
)

func TestGenerationAdvancesOnConfigurationChange(t *testing.T) {
    session := kubecapv1.CaptureSession{}
    session.Status.Generation = 3
    session.Annotations = map[string]string{"kubecap.io/config-hash": "old"}
    changed := advanceGeneration(&session, "new")
    if !changed || session.Status.Generation != 4 { t.Fatalf("generation=%d changed=%v", session.Status.Generation, changed) }
    if advanceGeneration(&session, "new") { t.Fatal("unchanged config advanced generation") }
}

func TestDeploymentOwner(t *testing.T) {
    pod := podWithOwner("ReplicaSet", "web-7d4f")
    owner, err := resolveWorkloadOwner(testClientWithDeployment("web"), pod)
    if err != nil || owner.Kind != "Deployment" || owner.Name != "web" { t.Fatalf("owner=%v err=%v", owner, err) }
}
```

`testClientWithDeployment` builds a fake controller-runtime client containing Deployment `web`, ReplicaSet `web-7d4f`, and their owner references. Add StatefulSet direct-owner and conflicting-policy tests.

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/controller -v`
Expected: FAIL because owner resolution and generation logic are absent.

- [ ] **Step 3: Implement controller and Agent stream contracts**

```go
// internal/controller/agent_client.go
package controller

import (
    "context"
    "github.com/kubenetworks/kubecap/internal/capture"
)

type AgentStream struct { Info capture.Info; Packets <-chan capture.Packet; Stats <-chan capture.Stats }
type AgentClient interface { Capture(context.Context, string, capture.Request) (AgentStream, error) }
```

`advanceGeneration` is deterministic and stores the new hash only after incrementing:

```go
func advanceGeneration(session *kubecapv1.CaptureSession, hash string) bool {
    if session.Annotations["kubecap.io/config-hash"] == hash { return false }
    if session.Annotations == nil { session.Annotations = map[string]string{} }
    session.Status.Generation++
    session.Annotations["kubecap.io/config-hash"] = hash
    return true
}
```

`ToCaptureRequest` copies policy fields, applies defaults, dereferences non-nil `SnapLen`/`StoreRaw`, selects a Running container ID, rejects hostNetwork, and includes Session ID/generation/Pod UID plus the config hash as `ConfigurationVersion`. The Agent client connects to the selected Agent Pod IP with mTLS, converts protobuf batches to Task 1 packets, validates Session/generation on every event, and closes the stream on mismatch.

The policy reconciler watches CapturePolicies and Pods, maps Deployment through ReplicaSet and StatefulSet directly, selects the oldest policy for duplicate workload targets, and creates one Session per Pod UID. The Session reconciler selects a Ready Agent on the same node, starts capture, feeds `Ingester.RunSession`, and increments generation on reconnect or config hash change. It updates `Pending/Running/Degraded/Completed/Failed`, actual mode, fallback reason, and counters. A new generation is started only after the previous stream has ended.

- [ ] **Step 4: Run fake-client and stream tests**

Run: `go test -race ./internal/controller -v`
Expected: PASS for Deployment, StatefulSet, duplicate policy, missing Agent, rolling Pod replacement, reconnect, config update, and mismatched Session events.

- [ ] **Step 5: Commit**

```bash
git add internal/controller
git commit -m "feat: reconcile continuous workload captures"
```

---

### Task 14: Kubernetes Token Authentication and Namespace Authorization

**Files:**
- Create: `internal/auth/authenticator.go`
- Create: `internal/auth/sessions.go`
- Create: `internal/auth/authorizer.go`
- Create: `internal/auth/redact.go`
- Test: `internal/auth/authenticator_test.go`
- Test: `internal/auth/authorizer_test.go`
- Test: `internal/auth/redact_test.go`

**Interfaces:**
- Consumes: Task 9 records/messages.
- Produces: `Identity`, `Authenticator.Login`, `SessionStore`, `Authorizer.Allowed`, `Verb`, and redaction functions.

- [ ] **Step 1: Write failing fake Kubernetes API tests**

```go
package auth

import (
    "context"
    "testing"
)

func TestLoginDoesNotRetainToken(t *testing.T) {
    a := NewAuthenticator(fakeAuthenticationClient("alice", nil), NewSessionStore(timeHour))
    session, identity, err := a.Login(context.Background(), "raw-secret-token")
    if err != nil || identity.Username != "alice" || session == "raw-secret-token" { t.Fatalf("identity=%v session=%q err=%v", identity, session, err) }
    if a.Sessions.ContainsToken("raw-secret-token") { t.Fatal("raw token retained") }
}

func TestNamespaceAuthorization(t *testing.T) {
    a := NewAuthorizer(fakeAuthorizationClient(map[string]bool{"alice/shop/viewpayload": true}))
    allowed, err := a.Allowed(context.Background(), Identity{Username: "alice"}, "shop", VerbViewPayload)
    if err != nil || !allowed { t.Fatalf("allowed=%v err=%v", allowed, err) }
    allowed, err = a.Allowed(context.Background(), Identity{Username: "alice"}, "other", VerbViewPayload)
    if err != nil || allowed { t.Fatalf("cross-namespace access allowed=%v err=%v", allowed, err) }
}
```

Define `timeHour` as `time.Hour`. Fake clients use client-go fake reactions to return TokenReview and SubjectAccessReview responses.

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/auth -v`
Expected: FAIL because auth types and methods are undefined.

- [ ] **Step 3: Implement TokenReview, opaque sessions, SAR, and redaction**

```go
// internal/auth/authenticator.go
package auth

import (
    "context"
    "fmt"
    "strings"
    "time"
    authenticationv1 "k8s.io/api/authentication/v1"
    metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type Identity struct { Username string; Groups []string; Expires time.Time }
type TokenReviewClient interface {
    Create(context.Context, *authenticationv1.TokenReview, metav1.CreateOptions) (*authenticationv1.TokenReview, error)
}
type Authenticator struct { client TokenReviewClient; Sessions *SessionStore }
func NewAuthenticator(client TokenReviewClient, sessions *SessionStore) *Authenticator {
    return &Authenticator{client: client, Sessions: sessions}
}
func (a *Authenticator) Login(ctx context.Context, token string) (string, Identity, error) {
    if strings.TrimSpace(token) == "" { return "", Identity{}, fmt.Errorf("token is required") }
    review, err := a.client.Create(ctx, &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token}}, metav1.CreateOptions{})
    if err != nil { return "", Identity{}, err }
    if !review.Status.Authenticated || review.Status.User.Username == "" { return "", Identity{}, fmt.Errorf("token is not authenticated") }
    identity := Identity{Username: review.Status.User.Username, Groups: append([]string(nil), review.Status.User.Groups...), Expires: time.Now().Add(8*time.Hour)}
    if !review.Status.ExpirationTimestamp.IsZero() && review.Status.ExpirationTimestamp.Time.Before(identity.Expires) {
        identity.Expires = review.Status.ExpirationTimestamp.Time
    }
    session, err := a.Sessions.Put(identity)
    return session, identity, err
}
```

`SessionStore.Put` generates a random 32-byte base64url ID with `crypto/rand`, stores only Identity and expiration in a mutex-protected map, and rejects already expired identities. `Get` deletes expired entries. `ContainsToken` exists only as a test-support inspection of stored session records and always returns false for a raw bearer token because no token field exists.

```go
// internal/auth/authorizer.go
package auth

import (
    "context"
    "strings"
    "sync"
    "time"
    authorizationv1 "k8s.io/api/authorization/v1"
    metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type Verb string
const (
    VerbCapture Verb = "capture"
    VerbViewTraffic Verb = "viewtraffic"
    VerbViewPayload Verb = "viewpayload"
)
type SubjectAccessReviewClient interface {
    Create(context.Context, *authorizationv1.SubjectAccessReview, metav1.CreateOptions) (*authorizationv1.SubjectAccessReview, error)
}
type authorizationKey struct { user, groups, namespace string; verb Verb }
type authorizationEntry struct { allowed bool; expires time.Time }
type Authorizer struct { client SubjectAccessReviewClient; mu sync.Mutex; cache map[authorizationKey]authorizationEntry }
func NewAuthorizer(client SubjectAccessReviewClient) *Authorizer {
    return &Authorizer{client: client, cache: make(map[authorizationKey]authorizationEntry)}
}
func (a *Authorizer) Allowed(ctx context.Context, id Identity, namespace string, verb Verb) (bool, error) {
    if id.Username == "" || namespace == "" { return false, nil }
    key := authorizationKey{user: id.Username, groups: strings.Join(id.Groups, "\x00"), namespace: namespace, verb: verb}
    a.mu.Lock(); entry, ok := a.cache[key]; a.mu.Unlock()
    if ok && time.Now().Before(entry.expires) { return entry.allowed, nil }
    review, err := a.client.Create(ctx, &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
        User: id.Username, Groups: id.Groups,
        ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: namespace, Verb: string(verb), Group: "", Resource: "pods"},
    }}, metav1.CreateOptions{})
    if err != nil { return false, err }
    allowed := review.Status.Allowed && !review.Status.Denied
    a.mu.Lock(); a.cache[key] = authorizationEntry{allowed: allowed, expires: time.Now().Add(30*time.Second)}; a.mu.Unlock()
    return allowed, nil
}
```

`NewAuthorizer` initializes the cache. Authorization uses core group, resource `pods`, supplied namespace and identity groups, fails closed, and caches decisions for at most 30 seconds. Redaction strips URL query strings and sensitive headers from `viewtraffic`; full values require `viewpayload`.

- [ ] **Step 4: Run auth tests**

Run: `go test -race ./internal/auth -v`
Expected: PASS for valid/expired/unauthenticated tokens, group SAR, fail-closed errors, cache expiry, and redaction.

- [ ] **Step 5: Commit**

```bash
git add internal/auth
git commit -m "feat: authenticate and authorize traffic access"
```

---

### Task 15: REST, WebSocket, Redaction, and PCAP Export API

**Files:**
- Create: `internal/serverapi/router.go`
- Create: `internal/serverapi/auth_handlers.go`
- Create: `internal/serverapi/policy_handlers.go`
- Create: `internal/serverapi/packet_handlers.go`
- Create: `internal/serverapi/export.go`
- Create: `internal/serverapi/websocket.go`
- Create: `internal/observability/metrics.go`
- Create: `internal/observability/audit.go`
- Test: `internal/serverapi/auth_handlers_test.go`
- Test: `internal/serverapi/packet_handlers_test.go`
- Test: `internal/serverapi/export_test.go`

**Interfaces:**
- Consumes: Tasks 11–14 and Task 2 CRDs.
- Produces: `NewRouter`, cookie login/logout, authorized policies/sessions/packets, live subscriptions, and streaming PCAP.

- [ ] **Step 1: Write failing cross-namespace and PCAP tests**

```go
package serverapi

import (
    "net/http"
    "net/http/httptest"
    "testing"
)

func TestPacketsRejectUnauthorizedNamespace(t *testing.T) {
    h := NewRouter(testDependencies(allowOnly("shop")))
    req := httptest.NewRequest(http.MethodGet, "/api/v1/packets?namespace=other", nil)
    req.AddCookie(authenticatedCookie("alice"))
    rr := httptest.NewRecorder()
    h.ServeHTTP(rr, req)
    if rr.Code != http.StatusForbidden { t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String()) }
}

func TestExportRejectsMixedLinkTypes(t *testing.T) {
    h := NewRouter(testDependencies(withCoverage(ExportCoverage{LinkTypes: []uint16{1, 113}})))
    req := httptest.NewRequest(http.MethodGet, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2", nil)
    req.AddCookie(authenticatedCookie("alice"))
    rr := httptest.NewRecorder()
    h.ServeHTTP(rr, req)
    if rr.Code != http.StatusConflict { t.Fatalf("status=%d", rr.Code) }
}
```

Test helpers construct fake auth/store/hub dependencies; they must not bypass the production authorization middleware.

- [ ] **Step 2: Verify failure**

Run: `go test ./internal/serverapi -v`
Expected: FAIL because Router and export coverage behavior are absent.

- [ ] **Step 3: Implement routes and PCAP writer**

Use Go 1.24 `http.ServeMux` method patterns for the exact spec routes. Add `type ExportCoverage = clickhouse.ExportCoverage` for the handler-facing coverage DTO, plus unauthenticated `GET /healthz` and `GET /readyz`; readiness fails when Kubernetes or ClickHouse dependencies are unavailable. Login accepts a maximum 16KiB JSON body, sets `HttpOnly`, `SameSite=Strict`, path `/`, and `Secure` for TLS requests. Mutations require an Origin check and random CSRF token. Logout deletes only the current opaque session.

Policy creation decodes a DTO with `storeRaw *bool` and `snapLen *int`, applies Task 2 defaults without overwriting explicit zero/false, checks `capture`, and uses the Server's CRD client. `PUT /api/v1/policies/{name}` validates the same DTO, preserves metadata/name/namespace, and updates the spec so Task 13 starts a new generation; `policy apply` chooses POST for absent resources and PUT for existing resources. Packet/message queries require `viewtraffic`; details are redacted unless `viewpayload`. Every Store filter receives the authorized namespace from the request, never from a client-supplied hidden field.

PCAP export checks `viewpayload`, requires namespace/session/from/to, performs coverage first, returns 409 for mixed link types, writes `Kubecap-Missing-Packets` and `Kubecap-Truncated` headers, then streams a `pcapgo.Writer` file header and packets ordered by generation/sequence. It never appends a text summary to the PCAP body.

WebSocket upgrades require a valid cookie, allowed Origin, namespace `viewtraffic`, and Session membership in that namespace. Slow-client gaps follow Task 12 and are sent as JSON rather than silently dropping.

`internal/observability/metrics.go` registers the spec's Prometheus counters/gauges/histograms for active captures, received/written/dropped packets, queue depth, ClickHouse latency, reconnect/fallback, reassembly memory, WebSocket gaps, and TokenReview/SAR denials; expose them at `GET /metrics` on a separate admin listener bound to the Pod for scraping. `audit.go` writes structured login-failure, policy-change, and export events with identity and namespace but no Token, raw payload, or full sensitive headers. Add tests proving metrics labels do not contain raw tokens or payloads and audit output excludes them.

- [ ] **Step 4: Run API tests**

Run: `go get github.com/gorilla/websocket@v1.5.3 && go test -race ./internal/serverapi -v`
Expected: PASS for login cookie flags, CSRF, policy defaults including explicit `storeRaw=false`, namespace denial, redaction, WebSocket authorization, mixed-link-type 409, and valid PCAP bytes.

- [ ] **Step 5: Commit**

```bash
git add internal/serverapi internal/observability go.mod go.sum
git commit -m "feat: expose authorized traffic analysis APIs"
```

---

### Task 16: Native React Packet Analyzer

**Files:**
- Create: `web/package.json`
- Create: `web/package-lock.json`
- Create: `web/tsconfig.json`
- Create: `web/vite.config.ts`
- Create: `web/index.html`
- Create: `web/src/types.ts`
- Create: `web/src/api.ts`
- Create: `web/src/App.tsx`
- Create: `web/src/components/LoginForm.tsx`
- Create: `web/src/components/PolicyForm.tsx`
- Create: `web/src/components/PacketTable.tsx`
- Create: `web/src/components/ProtocolTree.tsx`
- Create: `web/src/components/HexView.tsx`
- Create: `web/src/styles.css`
- Create: `web/embed.go`
- Create: `web/dist/index.html`
- Test: `web/src/components/HexView.test.tsx`
- Test: `web/src/App.test.tsx`
- Test: `web/e2e/analyzer.spec.ts`
- Modify: `internal/serverapi/static.go`

**Interfaces:**
- Consumes: Task 15 JSON/WebSocket contract.
- Produces: browser analyzer, embedded `web/dist`, redaction-aware details, and live-gap recovery.

- [ ] **Step 1: Write failing frontend component tests**

```tsx
// web/src/components/HexView.test.tsx
import { render, screen } from '@testing-library/react';
import { HexView } from './HexView';

it('renders offsets, hex and ASCII', () => {
  render(<HexView bytes={new Uint8Array([0x47, 0x45, 0x54, 0x20])} />);
  expect(screen.getByText('00000000')).toBeInTheDocument();
  expect(screen.getByText('47 45 54 20')).toBeInTheDocument();
  expect(screen.getByText('GET ')).toBeInTheDocument();
});
```

```tsx
// web/src/App.test.tsx
import { render, screen } from '@testing-library/react';
import App from './App';

it('shows a live gap warning', async () => {
  render(<App initialEvents={[{ type: 'gap', sessionID: 's', lastSequence: 8 }]} />);
  expect(await screen.findByText(/live data gap/i)).toBeInTheDocument();
});
```

- [ ] **Step 2: Verify frontend failure**

```bash
cd web
npm install
npm test -- --run
```

Expected: FAIL because `HexView`, `App`, and their props do not exist.

- [ ] **Step 3: Implement the typed UI and hex component**

```tsx
// web/src/types.ts
export interface Packet {
  sessionID: string;
  generation: number;
  sequence: number;
  timestamp: string;
  source: string;
  destination: string;
  protocol: string;
  length: number;
  summary: string;
  details: Record<string, unknown>;
  rawBase64?: string;
}
export type LiveEvent = { type: 'packet'; packet: Packet } | { type: 'gap'; sessionID: string; lastSequence: number };
```

```tsx
// web/src/components/HexView.tsx
export function HexView({ bytes }: { bytes: Uint8Array }) {
  const rows = Array.from({ length: Math.ceil(bytes.length / 16) }, (_, row) => {
    const part = bytes.slice(row * 16, row * 16 + 16);
    const hex = Array.from(part, b => b.toString(16).padStart(2, '0')).join(' ');
    const ascii = Array.from(part, b => b >= 32 && b <= 126 ? String.fromCharCode(b) : '.').join('');
    return { offset: (row * 16).toString(16).padStart(8, '0'), hex, ascii };
  });
  return <pre className="hex-view">{rows.map(row => <div key={row.offset}><span>{row.offset}</span> <span>{row.hex}</span> <span>{row.ascii}</span></div>)}</pre>;
}
```

`App` uses a virtualized packet table (`@tanstack/react-virtual`), protocol tree recursion for JSON objects, selected-field byte highlighting, structured filters, policy creation, Token login, live follow/pause, and a visible gap banner. A gap triggers an authorized HTTP query from the last acknowledged sequence before resuming live events. Raw hex is requested only when selected and the server returns `rawBase64`; 403 displays an explicit permission message.

Use React/TypeScript, Vitest, Testing Library, jsdom, and Playwright. Add this embedding entrypoint and commit the generated `web/dist` assets so a clean `go build` does not require Node:

```go
// web/embed.go
package web

import "embed"

//go:embed all:dist
var Dist embed.FS
```

`internal/serverapi/static.go` uses `fs.Sub(web.Dist, "dist")` and serves the SPA fallback to `index.html` only for non-API GET paths. The production UI is rebuilt and recommitted whenever source changes; `npm run build` output is verified by a clean-checkout Go build test.

- [ ] **Step 4: Run unit, browser, and production-build tests**

```bash
cd web
npm test -- --run
npm run build
npx playwright install chromium
npx playwright test
```

Expected: component tests and Chromium login → policy → live packet → details/hex → pause/gap recovery → export flow PASS; `web/dist` exists for embedding.

- [ ] **Step 5: Commit**

```bash
git add web internal/serverapi/static.go
git commit -m "feat: add native web packet analyzer"
```

---

### Task 17: Helm Deployment, Images, and CLI Entrypoints

**Files:**
- Create: `charts/kubecap/Chart.yaml`
- Create: `charts/kubecap/values.yaml`
- Create: `charts/kubecap/templates/server.yaml`
- Create: `charts/kubecap/templates/agent.yaml`
- Create: `charts/kubecap/templates/rbac.yaml`
- Create: `charts/kubecap/templates/tls.yaml`
- Create: `charts/kubecap/templates/networkpolicy.yaml`
- Create: `charts/kubecap/templates/ingress.yaml`
- Create: `charts/kubecap/templates/clickhouse-demo.yaml`
- Create: `build/Dockerfile.server`
- Create: `build/Dockerfile.agent`
- Modify: `build/Dockerfile`
- Create: `internal/cli/root.go`
- Create: `internal/cli/install.go`
- Create: `internal/cli/web.go`
- Create: `internal/cli/policy.go`
- Create: `internal/platformtls/manager.go`
- Create: `internal/platformtls/manager_test.go`
- Create: `cmd/kubecap/main.go`
- Create: `cmd/kubectl-cap/main.go`
- Create: `cmd/kubecap-server/main.go`
- Create: `cmd/kubecap-agent/main.go`
- Delete: `cmd/main.go`
- Delete: `cmd/kubecap/cmds/cap.go`
- Modify: `Makefile`
- Test: `internal/cli/policy_test.go`
- Test: `charts/kubecap/tests/render_test.sh`

**Interfaces:**
- Consumes: all previous services and UI.
- Produces: four runnable binaries, two container images, install/status/web/policy/uninstall commands, and a reproducible Helm release.

- [ ] **Step 1: Write failing CLI and Helm rendering tests**

```go
package cli

import (
    "os"
    "path/filepath"
    "testing"
)

func TestPolicyTokenFile(t *testing.T) {
    path := filepath.Join(t.TempDir(), "token")
    if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil { t.Fatal(err) }
    got, err := readToken(path, "")
    if err != nil || got != "secret" { t.Fatalf("token=%q err=%v", got, err) }
    if _, err := readToken("", ""); err == nil { t.Fatal("expected missing token error") }
}
```

`render_test.sh` runs `helm template` for external and embedded ClickHouse, asserts one Server replica, Linux Agent DaemonSet, `hostPID`, all required capabilities, no Agent user Service, NetworkPolicy, the mTLS Secret/RBAC, HTTPS Ingress, and correct default resource/queue/TTL values. URI-SAN generation is verified by `internal/platformtls` tests. The chart test also renders `agent.privileged=true` and confirms the warning in CLI install output.

- [ ] **Step 2: Verify failure**

```bash
go test ./internal/cli ./internal/platformtls -v
bash charts/kubecap/tests/render_test.sh
```

Expected: both FAIL because CLI and templates are absent.

- [ ] **Step 3: Implement chart and thin commands**

Use these exact Helm defaults:

```yaml
server:
  replicas: 1
agent:
  privileged: false
  hostPID: true
  capabilities: ["SYS_ADMIN", "SYS_PTRACE", "NET_RAW", "NET_ADMIN", "BPF", "PERFMON", "SYS_RESOURCE", "IPC_LOCK"]
clickhouse:
  embedded:
    enabled: false
    storage: 20Gi
  dsn: ""
  credentialsSecret: ""
  metadataTTL: 168h
  rawTTL: 24h
ingress:
  enabled: false
  tls: true
networkPolicy:
  enabled: true
```

`charts/kubecap/templates/tls.yaml` declares the empty mTLS Secret and RBAC allows the Server to get/create/update Secrets in its own namespace. `internal/platformtls.Manager.Ensure` runs before Server readiness: it preserves an existing CA or generates a new CA, issues Agent server and Server client certificates with fixed URI SANs using Go `crypto/x509`, and atomically updates the Secret. Agent Pods mount that Secret and wait for Kubernetes to satisfy the volume before starting. Certificate renewal retains the CA; CA rotation first writes a combined trust bundle, rolls Agents and Server, then removes the old CA after all pods use the new chain. Add tests for idempotent Ensure, URI verification, renewal, and two-phase CA rotation. Agent does not mount the host root filesystem. Demo ClickHouse is explicitly single-replica with PVC and a warning in NOTES.

Cobra roots share flags and logic. `install/status/uninstall` invoke the embedded Helm chart. `web` binds only `127.0.0.1`, opens the URL, and shuts down on context cancellation. Policy commands read `--token-file` or `KUBECAP_TOKEN`, use `--server` or temporary port-forward, and never log tokens. `uninstall` requires `--yes` and leaves ClickHouse data intact.

Server/Agent `main` packages propagate errors to nonzero exits and handle SIGINT/SIGTERM with 10-second cleanup. Delete the old `cmd/main.go` entrypoint and `cmd/kubecap/cmds/cap.go` local pcap loop after the replacement commands compile. Makefile targets are `test`, `test-integration`, `build-cli`, `build-images`, `generate-bpf`, `helm-test`, and `e2e`.

- [ ] **Step 4: Build all targets and render charts**

```bash
go get helm.sh/helm/v3@v3.18.4
go mod tidy
go list -m github.com/cilium/ebpf github.com/ClickHouse/clickhouse-go/v2 google.golang.org/grpc google.golang.org/protobuf
go test ./internal/cli ./internal/platformtls ./cmd/...
go build ./cmd/kubecap ./cmd/kubectl-cap
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/kubecap-server ./cmd/kubecap-agent
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build ./cmd/kubecap-server ./cmd/kubecap-agent
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build ./cmd/kubecap ./cmd/kubectl-cap
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/kubecap ./cmd/kubectl-cap
docker build -f build/Dockerfile.server -t kubecap-server:test .
docker build -f build/Dockerfile.agent -t kubecap-agent:test .
docker run --rm --entrypoint tcpdump kubecap-agent:test --version
docker run --rm --entrypoint nsenter kubecap-agent:test --version
docker run --rm --entrypoint ip kubecap-agent:test -V
helm lint charts/kubecap
bash charts/kubecap/tests/render_test.sh
```

Expected: `go list -m` reports exactly `cilium/ebpf v0.20.0`, `clickhouse-go/v2 v2.40.3`, `grpc v1.76.0`, and `protobuf v1.36.10`; all builds and chart assertions PASS; Linux images contain Server/Agent, tcpdump, nsenter, iproute2, and committed BPF objects.

- [ ] **Step 5: Commit**

```bash
git add charts build cmd internal/cli internal/platformtls Makefile go.mod go.sum
git commit -m "feat: package and operate kubecap platform"
```

---

### Task 18: Kind End-to-End, Performance, and User Documentation

**Files:**
- Create: `tests/e2e/kind-config.yaml`
- Create: `tests/e2e/workloads.yaml`
- Create: `tests/e2e/rbac.yaml`
- Create: `tests/e2e/run.sh`
- Create: `tests/e2e/rollout_test.go`
- Create: `tests/e2e/performance_test.go`
- Create: `tests/e2e/kernel-matrix.md`
- Create: `tests/e2e/README.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: the complete Task 17 deployment.
- Produces: repeatable e2e evidence, measured performance report, quickstart, RBAC examples, limitations, and troubleshooting.

- [ ] **Step 1: Add failing end-to-end assertions before environment automation**

```go
//go:build e2e

package e2e

import "testing"

func TestRolloutCreatesNewSession(t *testing.T) {
    env := requireCluster(t)
    oldUID := env.WaitForSession(t, "shop", "web")
    env.RolloutRestart(t, "shop", "web")
    newUID := env.WaitForNewSession(t, "shop", "web", oldUID)
    if newUID == oldUID { t.Fatal("Pod UID did not change") }
    env.AssertPackets(t, "shop", newUID, "HTTP")
    env.AssertSessionMode(t, newUID, "ebpf")
}
```

Add explicit tests for forced libpcap, `auto` fallback, explicit-eBPF rejection of `bpfFilter`, hostNetwork `Unsupported`, raw-disabled export, mixed-link-type 409, two RBAC users, payload denial, HTTPS Ingress, Agent restart cleanup, and ClickHouse outage/drop reporting.

- [ ] **Step 2: Verify the e2e test fails without a configured cluster**

Run: `go test -tags=e2e ./tests/e2e -run TestRolloutCreatesNewSession -v`
Expected: FAIL with a clear missing `KUBECAP_E2E_KUBECONFIG` setup error, not a panic.

- [ ] **Step 3: Implement repeatable environment and performance verification**

`run.sh` creates a three-node Kind cluster, loads locally built amd64/arm64-appropriate images, installs demo ClickHouse, applies a static-Go HTTP workload without shell and a StatefulSet, generates HTTP/DNS/TCP/UDP traffic, creates ServiceAccounts and Roles for `capture`, `viewtraffic`, and `viewpayload`, and runs the e2e suite. It preserves namespaces/logs on failure and cleans the cluster only on explicit success or `--cleanup`.

The performance test records node/kernel/CNI/ClickHouse/architecture details, runs 10 Sessions at aggregate 5000 packets/s with mean packet size about 1KiB for 30 minutes, and asserts:

```text
internal queue drops = 0
live p95 latency <= 2s
Server maximum RSS <= 2GiB
no monotonic post-warmup memory growth
all kernel/reader drops match Session/UI counters
```

Add a higher-rate run that verifies bounded queues, accurate drops, and no unbounded retries. Never report the performance criteria as passed without the generated measurements.

`kernel-matrix.md` records separate amd64/arm64 results for Linux 5.8, 5.15, 6.1, and 6.6 with BTF enabled. On each VM run `KUBECAP_EBPF_TEST=1 go test ./internal/agent/ebpf -run 'TestVethCapture|TestStaleFilterCleanup' -v` and the Kind capture test. Record `uname -a`, `/sys/kernel/btf/vmlinux` availability, test output, and any unsupported kernel explicitly; an unexecuted row is marked `NOT VERIFIED`, never `PASS`.

- [ ] **Step 4: Run full verification and validate the documented quickstart**

```bash
go test -race ./...
go test -tags=integration ./...
bash tests/e2e/run.sh
helm lint charts/kubecap
```

Expected: all tests and e2e assertions PASS. Follow the rewritten README from a clean shell to verify Helm/CLI install, `kubecap web`, `kubectl cap web`, Token login, policy creation, rollout following, Ingress, and PCAP opening in Wireshark.

- [ ] **Step 5: Commit**

```bash
git add tests/e2e README.md
git commit -m "test: verify continuous capture platform end to end"
```

---

## Final Verification

Run from the repository root after all tasks:

```bash
git status --short
go test -race ./...
go test -tags=integration ./...
go build ./cmd/kubecap ./cmd/kubectl-cap ./cmd/kubecap-server ./cmd/kubecap-agent
helm lint charts/kubecap
bash tests/e2e/run.sh
```

Expected: working tree contains no unintended files; all unit/integration/e2e checks pass; any unavailable privileged or multi-kernel check is reported as not verified rather than claimed as passed.
