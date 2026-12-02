# Final whole-branch fix report

Started from `d550cd0058162d4bcc6ef8e51ed87f2301cdab57`, with a clean worktree. This report is updated with implemented and verified increments; pending items are not claimed as complete.

## Finding 1 — apps workload authorization: FIXED

Commit `02760d5` (`fix: authorize apps resources before workload discovery`) adds complete `ResourceAccess` attributes to the Authorizer, keeps core-Pod custom verbs compatible, separates cache keys by group/resource/verb, and requires fail-closed `get` and `list` SARs for both apps Deployments and StatefulSets before either backend list.

RED: `go test ./internal/auth ./internal/serverapi -run 'TestResourceAuthorizationUsesCompleteAttributesAndSeparateCacheEntries|TestWorkloadListingFailsClosedBeforeBackendOnAppsDenial' -v` failed because `AllowedResource`/`ResourceAccess` did not exist.

GREEN: the focused resource/SAR/API tests passed, including denial of each apps get/list permission with zero backend lists. `go test ./internal/auth ./internal/serverapi` and `go test -race ./internal/auth ./internal/serverapi` passed.

## Finding 2 — Agent generation, framing, and compatibility: FIXED

The stream increment adds one Agent-wide, concurrency-safe per-Session coordinator before every engine/mode. Non-newer generations fail with `FailedPrecondition`; a successor cancels its predecessor and waits for engine/RPC cleanup before starting. A new `StopCapture` RPC and production `AgentStream.Stop` acknowledgment are used by controlled controller stops. Packet batches retain the 256/10 ms bounds and also use conservative serialized-byte accounting with a 3 MiB ceiling below gRPC's default 4 MiB receive limit; single oversized packets become explicit transport queue drops rather than inevitable send failures. Production now calls `GetInfo`, compares release majors (exact match for development versions), and exposes `AgentIncompatible` in Session conditions. `buf.gen.yaml` now regenerates in place.

RED evidence: generation/framing tests initially failed on missing `Service.maxEventBytes`; stop/compatibility tests failed on missing `StopCapture`, `AgentCompatibilityError`, `AgentStream.Stop`, and `stopRun`.

GREEN evidence: focused tests passed for libpcap-to-libpcap and eBPF-to-libpcap cleanup ordering, equal/delayed stale rejection, exact-boundary batches, single-oversize Stats, 100 x 65535-byte packets over default-limit gRPC, stop acknowledgment, and visible incompatibility. `go test ./internal/agent/rpc ./internal/agent ./internal/controller ./cmd/kubecap-server` and `go test -race ./internal/agent/rpc ./internal/controller` passed. `go run github.com/bufbuild/buf/cmd/buf@v1.47.2 generate` refreshed committed bindings in place.

## Finding 3 — generation-aware complete bounded recovery: FIXED

Hub gaps now retain sorted per-generation inclusive ranges. Compaction includes every drained packet/batch and any earlier drained gap, plus the current undelivered chunk. The single-range fields and legacy `lastSequence` remain compatible, while WebSocket JSON adds generation/from/through/ranges. Browser recovery filters by `(sessionID, generation, sequence)` with inclusive endpoints, merges bounded pages into at most 5,000 pending canonical keys, bounds live recovery buffering to the same window, and converts an overflowing 16-gap queue into a complete all-generation Session reconciliation instead of dropping recovery work. Partial-page retry privacy and numeric queue ordering are preserved.

RED evidence: new Go tests failed on missing generation/range fields; browser tests failed to recover packet 41, multi-generation ranges, and the former sequence-999 boundary.

GREEN evidence: focused Hub/WebSocket tests passed; all 25 `web/src/App.test.tsx` tests passed, including multi-generation and six-page/6,000-packet recovery with a 5,000-packet result window. `go test ./internal/ingest ./internal/serverapi`, `go test -race ./internal/ingest ./internal/serverapi`, and `npm --prefix web run build` passed; `web/dist` was refreshed.

## Finding 4 — capture filters, limits, and loss telemetry: FIXED

The inherited in-progress increment was preserved. libpcap now applies independent fractional packet/byte token buckets before emission, safely conjoins raw and structured BPF expressions, and emits cumulative five-second/terminal Stats. eBPF retains fractional refill remainders, checks multiplication/addition bounds, exposes distinct packet/byte rate-drop counters, and both amd64/arm64 objects and bindings were regenerated. Ingestion queue drops now synchronously notify the controller, which marks the Session `Degraded` with reason `IngestionQueueFull`; protobuf and controller metrics carry the distinct counters.

RED: `go test ./internal/ingest ./internal/controller -run 'TestBoundedQueueDropsAndCountsOverflow|TestIngestionQueueLossMarksSessionDegraded|TestAgentClientUsesMTLSInfoHandshakeAndPropagatesStreamDataAndErrors' -v` failed with zero queue notifications and a nil `OnQueueDrop` callback. The wider focused run also failed because generated eBPF config types lacked the new fields and maximal-rate checked refill did not recover. `go test -race ./internal/agent/libpcap -v -timeout 45s` then exposed a periodic-Stats/full-output cleanup deadlock.

GREEN: the original focused command and `go test ./internal/capture ./internal/agent/libpcap ./internal/agent/rpc ./internal/agent/ebpf ./internal/ingest ./internal/controller` passed. Periodic telemetry is nonblocking while packet backpressure is unchanged; the corrected maximal-rate test advances a full second after the preceding arrival. `go test -race ./internal/capture ./internal/agent/libpcap ./internal/agent/rpc ./internal/agent/ebpf ./internal/ingest ./internal/controller` passed. `docker run ... golang:1.24-bookworm ... go generate ./internal/agent/ebpf` regenerated both objects with Linux clang/LLVM/libbpf headers; compiler loop-unroll warnings were unchanged in the existing filter loops. Kernel execution of the new fractional-refill integration test was not run on macOS and remains NOT VERIFIED here.

## Findings 5–10 and must-fix minors

In progress. No completion claim yet.

## Final verification

Not yet run. Kernel-matrix and Wireshark results remain NOT VERIFIED.
