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

The inherited in-progress increment was preserved. libpcap now applies independent fractional packet/byte token buckets before emission, safely conjoins raw and structured BPF expressions, and emits cumulative five-second/terminal Stats. Its terminal snapshot also parses tcpdump's bounded kernel-drop report into `RingBufferDropped`, so OS capture loss is no longer invisible. eBPF retains fractional refill remainders, checks multiplication/addition bounds, exposes distinct packet/byte rate-drop counters, and both amd64/arm64 objects and bindings were regenerated. Ingestion queue drops now synchronously notify the controller, which marks the Session `Degraded` with reason `IngestionQueueFull`; protobuf and controller metrics carry the distinct counters.

RED: `go test ./internal/ingest ./internal/controller -run 'TestBoundedQueueDropsAndCountsOverflow|TestIngestionQueueLossMarksSessionDegraded|TestAgentClientUsesMTLSInfoHandshakeAndPropagatesStreamDataAndErrors' -v` failed with zero queue notifications and a nil `OnQueueDrop` callback. The wider focused run also failed because generated eBPF config types lacked the new fields and maximal-rate checked refill did not recover. `go test -race ./internal/agent/libpcap -v -timeout 45s` then exposed a periodic-Stats/full-output cleanup deadlock.

GREEN: the original focused command and `go test ./internal/capture ./internal/agent/libpcap ./internal/agent/rpc ./internal/agent/ebpf ./internal/ingest ./internal/controller` passed. Periodic telemetry is nonblocking while packet backpressure is unchanged; the corrected maximal-rate test advances a full second after the preceding arrival. `go test -race ./internal/capture ./internal/agent/libpcap ./internal/agent/rpc ./internal/agent/ebpf ./internal/ingest ./internal/controller` passed. Final re-review added `TestEngineReportsTerminalTcpdumpKernelDrops`, which was RED at zero and now passes along with the libpcap race suite. `docker run ... golang:1.24-bookworm ... go generate ./internal/agent/ebpf` regenerated both objects with Linux clang/LLVM/libbpf headers; compiler loop-unroll warnings were unchanged in the existing filter loops. Kernel execution of the new fractional-refill integration test was not run on macOS and remains NOT VERIFIED here.

## Finding 5 — coordinated termination and terminal loss: FIXED

Controlled Session stops now request `StopCapture` and await Agent engine/RPC cleanup before canceling local stream channels. Manager-root cancellation no longer preempts that acknowledgment. The RPC finish path retains failed batches for accounting, drains queued engine events, reports explicit `transport delivery unknown (discarded=N)` on canceled/failed delivery, folds transport drops into cumulative Stats, and avoids duplicate terminal snapshots. Both engines emit bounded, live-context terminal Stats; eBPF includes kernel packet/byte drop counters before deleting its config map. Uncontrolled stream failures persist `CaptureSession.Status.TransportLossUnknown` across reconnects rather than presenting reconciled zero loss.

Production ingestion uses an opt-in ten-second coordinated drain. It stops and closes the producer once, transfers buffered Agent input with explicit overflow accounting, and writes partial batches with a live deadline even when queue closure wins the cancellation select race. Legacy callers without `FinalFlushTimeout` retain abandonment behavior. Server shutdown stops HTTP/admin, waits for controller/ingestion workers and their final writes, and closes ClickHouse last under the same overall deadline.

RED: the focused Finding 5 run failed on missing `FinalFlushTimeout`, `flushInterval`, and `TransportLossUnknown`; Linux `go test ./internal/agent/ebpf -run TestCaptureEmitsTerminalStatsOnCancellation -v` returned nil terminal Stats. Separate REDs showed manager cancellation before remote drain and discarded libpcap terminal Stats with a full output. Race repetition also reproduced `write ingestion batch: context canceled` when queue closure preceded the cancellation branch.

GREEN: `go test ./internal/ingest ./internal/controller ./internal/agent/rpc ./internal/agent/libpcap ./cmd/kubecap-server` and `go test -race` for the same packages passed. `go test -race ./cmd/kubecap-server -run TestShutdownServerFlushesPendingIngestionWithLiveContextBeforeClose -count=20` passed. Linux container `go test ./internal/agent/ebpf` passed in full. Tests exercise the real RPC finish, ingester, controller stop ordering, and `shutdownServer`; the pending-batch Store is a test double, not a live ClickHouse integration run.

## Finding 6 — Server-wide memory and auth bounds: FIXED

A concurrency-safe `protocol.ReservationBudget` now backs every Session reassembler owned by the Server's single Ingester. Production defaults to one 512 MiB aggregate ledger while each reassembler retains its own Session-qualified connection/flow maps. Reservations are atomic under concurrent pressure, per-flow and connection limits remain enforced, and `Close` releases exactly the ending Session's charges. Production pressure gauges and memory/flow/connection limit counters are called by the actual ingestion factory.

Auth sessions have full expiry sweeps on both reads and writes, 4,096 global and 128 per-user fresh-session caps, and reject capacity without evicting another user's session. SAR entries have full expiry sweeps, 4,096 global and 512 per-user caps; cache pressure skips caching but still returns a fresh fail-closed SAR result, and API failures remain uncached. CSRF records are swept on login and validation and capped at 4,096. Login uses bounded one-minute fixed windows (10 per actual peer IP, 100 process-global, at most 1,024 peer records), returns 429 with `Retry-After` before TokenReview, and does not trust forwarded headers. Existing Origin, CSRF, redaction, and export defenses are unchanged.

RED: the Finding 6 focused run failed on missing shared-budget APIs/configuration, auth capacity fields/errors, and Router throttle/clock/CSRF controls.

GREEN: `go test ./internal/protocol ./internal/ingest ./internal/auth ./internal/serverapi` passed, including cross-Session pressure/reclamation, production metrics, never-revisited fake-clock expiry, capacity, and pre-TokenReview throttle tests. `go test -race ./internal/protocol ./internal/ingest ./internal/auth ./internal/serverapi` passed. The complete existing API security suite passed after the Router changes.

## Finding 7 — timestamp-based ClickHouse TTL: FIXED

Packets and raw payloads now use `TTL eventTime + ...`; protocol messages use `TTL messageTimestamp + ...`. The same columns are carried through all three `ALTER TABLE ... MODIFY TTL` statements. `PARTITION BY eventDate` remains unchanged. This prevents 23:59:59 records from becoming TTL-eligible at the following midnight.

RED: `go test ./internal/storage/clickhouse -run TestMigrateCreatesConfiguredTTLBeforeAlter -v` failed on every CREATE and ALTER with the former `eventDate` TTL.

GREEN: `go test ./internal/storage/clickhouse` passed. Real ClickHouse 25.8 `go test -tags=integration ./internal/storage/clickhouse -run TestMigrateTTLAndOrderKeys -v` passed initial and changed-TTL migration, timestamp expressions, daily partitions, and order keys. The test required the active Colima `DOCKER_HOST`, an isolated Docker config, and `TESTCONTAINERS_RYUK_DISABLED=true` because the macOS socket cannot be bind-mounted into Ryuk; the test terminated its own container successfully.

## Finding 8 — atomic, snapshot-consistent, warned PCAP: FIXED

`StreamExport` now reads canonical selected metadata plus optional raw payloads in one ClickHouse statement/snapshot with a nullable left join. The handler spools a complete PCAP to a 0600 temporary file with a 1 GiB bound, computes actual total/missing/truncated state, validates ordering, metadata/raw identity, and metadata-plus-raw link types, and only then commits HTTP 200. Pre-row and mid-iteration failures return an error with no PCAP success response. Completed responses carry `Content-Length`; a response-copy failure panics with `http.ErrAbortHandler` so net/http cannot cleanly finish a truncated stream. Only completed exports are audited as complete.

The browser client returns `{blob,missing,truncated}` from response headers. The analyzer keeps missing-count and snapLen warnings visible in a dedicated warning status after download. Existing viewpayload, namespace, Origin, fetch-metadata, CSRF, raw-content, and audit gates remain in the suite.

RED: server tests failed on missing snapshot-record support; browser tests observed undefined warning fields and the unconditional “PCAP export ready” message.

GREEN: `go test ./internal/serverapi ./internal/storage/clickhouse` and race tests passed, including pre-row/midstream abort, missing-raw mixed-link, and late raw-link mismatch. Real ClickHouse 25.8 `TestExportCoverageAndRawStream` passed with an explicit metadata-only selected row and canonical raw content. Browser `npm --prefix web test -- --run src/api.test.ts src/App.test.tsx` passed all 32 tests and `npm --prefix web run build` passed; committed dist was refreshed. Wireshark execution remains NOT VERIFIED.

## Finding 9 — production analyzer state: FIXED

Real `DecodePacket` now persists deterministic metadata-only frame/layer/network/transport trees with absolute captured-frame offsets. No application payload is copied into these trees. Capture timestamps propagate through bidirectional HTTP and DNS correlation; matched responses carry actual capture-time latency. Production ingestion stores those message timestamps, associations, packet sequences, and latency.

The web client has typed protocol-message filters/models and renders message/flow/request associations, packet links, latency, and recursive details. One latest-request-wins resource path refreshes Sessions, workloads, policies, and messages immediately on relevant changes, after policy creation, and every two seconds; cleanup/auth generation invalidates old responses. WebSocket reconnect uses cancellable 100 ms-to-2 s backoff. Because Hub subscriptions have no replay, each successful reconnect emits an all-generation reconciliation into the existing bounded 5,000-packet HTTP recovery path. The policy form exposes packet/byte limits and structured source/destination CIDR and validated port-range controls without emitting unrelated defaults.

RED: golden decode failed on empty DetailsJSON; timestamp/latency tests failed on missing Segment/ApplicationMessage APIs; browser tests failed on missing message APIs/panel, no immediate Session refresh, and no second socket after close; the policy test could not find Source CIDRs.

GREEN: `go test ./internal/protocol ./internal/ingest ./internal/serverapi` and race tests passed. `TestRunSessionParsesBidirectionalHTTPWithoutSYN` proves actual captured-frame detail persistence, 375 ms matched HTTP latency, and associations. `TestCapturedFrameIngestionProducesAuthorizedProtocolTree` covers real frame → Ingester → authorized API with an absolute source offset. The final web run passed all 49 tests, including explicit-zero legacy gap recovery, view-only refresh under policy/workload 403s, polling, reconnect cancellation/reconciliation, and controls. `npm --prefix web run build` refreshed dist. `npm --prefix web run test:e2e` then passed both production-Router Playwright flows, including recovered packet 11, hex highlighting, PCAP magic/download, and viewpayload messaging. The PCAP writer remains the legacy microsecond format for compatibility.

## Finding 10 — CLI namespaces, legacy auth, and uninstall: FIXED

Policy forwarding now uses `platformNamespace` (default `kubecap-system`) independently of the policy target `--namespace`. The explicit `--platform-namespace` flag works for all commands; install/status/web/uninstall preserve their historical `--namespace` alias when it is absent. List/apply/delete API authorization still uses the target namespace. Both entrypoints restore `k8s.io/client-go/plugin/pkg/client/auth`, covering legacy kubeconfig providers including OIDC.

After successful Helm uninstall, the CLI deletes only `capturepolicies.kubecap.io` and `capturesessions.kubecap.io`, tolerating already-absent CRDs. Helm failure performs no CRD deletion; cleanup failure is reported rather than claiming success. ClickHouse resources and PVC data are not targeted. CLI output and README distinguish this from standalone Helm's normal `crds/` retention and document automatic forwarding, reconnect reconciliation, and explicit unknown transport loss.

RED: namespace/auth/uninstall focused tests failed on missing controls, and both entrypoints initially returned `no Auth Provider found for name "oidc"`.

GREEN: `go test ./internal/cli ./cmd/kubecap ./cmd/kubectl-cap` and `go test -race` for the same packages passed. The fake API discovery request used only `/api/v1/namespaces/kubecap-system/services/kubecap-server`; both legacy OIDC transports constructed successfully. Fake apiextensions tests proved the two capture CRDs were removed while an unrelated CRD survived, and command tests verified ordering and retained-data output. No real cluster uninstall was run in this increment.

## Must-fix minors — Make, seccomp, Origin, supported use: FIXED

`make e2e` now checks and executes the real executable `tests/e2e/run.sh`. The Agent renders `Localhost` profile `kubecap/kubecap-agent.json`, vendored from Moby v27.5.1's reviewed default with `SCMP_ACT_ERRNO` and capability-gated `setns`/`bpf`/`perf_event_open` rules matching the chart. Render tests validate both the Pod field and those rules. The Kind harness installs that file on each disposable node; production documentation makes node-profile installation an explicit prerequisite rather than pretending `RuntimeDefault` is compatible.

Login now rejects absent Origin before TokenReview. Both CLI entrypoints send the selected Server's actual HTTP(S) origin, which works with same-host loopback forwarding and configured direct/Ingress origins. Mutation Origin+CSRF and Origin-less export Referer/fetch-metadata+CSRF gates were rerun unchanged. README documents the profile, separate namespaces, bounded state, actual reconnect/reconciliation, atomic export warnings, and unknown transport accounting.

RED: Helm rendering lacked `seccompProfile`; absent-Origin login returned 200; CLI login omitted Origin.

GREEN: `make -n e2e`, executable/shell syntax checks, and `bash charts/kubecap/tests/render_test.sh` passed. Focused login, CLI Origin, mutation, and all export security tests passed. The real Kind run remains the required runtime proof for this seccomp profile and is recorded in final verification, not assumed from rendering.

## Final verification

Additional verified increments: Finding 4 `cad9f8f`; Finding 5 `f2c5ae9`; Finding 6 `5bb4603`; Finding 7 `3db55aa`; Finding 8 `158f14f`; Finding 9 `a2cd0e2`; Finding 10 `2d632a9`; minors `5935096`; full-suite fixture corrections `4b3c11a`; terminal tcpdump kernel-loss re-review `f902b55`; Kind seccomp installation `74824a0`; configurable test login burst and policy isolation `7d8f40e`; rollout generation synchronization `b4d597d`; CLI-policy hash synchronization `deed7a8`.

- `go test ./...`, `go vet ./...`, and full `go test -race ./...` passed. `git diff --check` passed.
- All four production entrypoints built. Helm lint and render assertions passed, including the seccomp capability rules and default login limits.
- All 49 web tests passed, production dist rebuilt, and both production-Router Playwright tests passed.
- The complete real ClickHouse 25.8 integration package passed (`go test -tags=integration ./internal/storage/clickhouse -v -timeout 20m`), using the active Colima socket, isolated Docker config, and disabled incompatible Ryuk mount.
- Full performance acceptance plus overload passed under Kind arm64 Linux 6.8 with the reviewed Agent seccomp profile. Acceptance ran the full 30-minute measurement: 8,607,600 live packets, zero WebSocket gaps, zero reported normal-load drops, live p95 515.7755 ms, max Server RSS 159,625,216 bytes. Overload ran its default 90-second requested phase and passed with explicit agent queue=442, ingestion queue=180, ingestion write=29,570, and outage drop delta=29,750; API drops matched. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.edrvFY/performance-acceptance.json` and `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.edrvFY/performance-overload.json`.
- The separate clean default functional/security suite passed all selected tests in 268.447 seconds, including rollout, eBPF HTTP/DNS/TCP/UDP, forced libpcap, fallback, hostNetwork rejection, raw-disabled/mixed-link export, RBAC/CLI, HTTPS forwarding, Agent restart/TC cleanup, ClickHouse outage recovery, and tcpdump PCAP reading. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.aYLyyh`.
- Earlier interrupted/failed Kind attempts are not counted. They exposed and led to fixes for the legacy zero-range gap, view-only optional-resource refresh, test login burst configuration, rollout generation selection, and Kind profile installation. Only the final clean PASS runs above are completion evidence.

Kernel-matrix rows other than the executed arm64 Linux 6.8 Kind path remain NOT VERIFIED. Wireshark GUI/CLI was not executed and remains NOT VERIFIED; tcpdump successfully read the functional PCAP, which is not a Wireshark claim. No B/C/D implementation is included.

## Remediation re-review R1–R4 and M1: FIXED

The clean base was `6767d0d347502d6689d167e354cf29b32428fb5a`. Implementation increments, in order:

- `173e5efe2d1f807b7c47cce3d04eec7bc0be0113` — bounded Agent generation replay history.
- `545f0cad25d744b74a0af1bff07ffe1b6192adf9` — shared deployed release identities.
- `d7374133b32aa25d401a95edfd92bb89322f2b4d` — bounded concurrent PCAP export spooling.
- `363361c82be027bedbbcc07593f9beb60364ae15` — Session health UI and finite policy defaults; refreshed `web/dist`.
- `77c9703337c85cc5aec1dbaf6df103533ee668e2` — cancellation-window empty-history regression fix.
- `a8f2b0515f9cd4a2bcd462d86942955bb78a554b` — aggregate-capacity `Retry-After` consistency.
- `023ea011ff1404864458c2d649900127715f510d` — required explicit Docker image release identity.

### R1 — bounded Agent generation tombstones: FIXED

`streamCoordinator` now timestamps only fully released generations, expires inactive history after a ten-minute replay-shield window, and caps total retained/active Session records at 4,096. Equal/older retained generations fail with `FailedPrecondition`; a newer controller generation may still replace a completed one. At capacity, a brand-new ID fails with `ResourceExhausted` before engine start rather than unsafely evicting an unexpired tombstone. CaptureSession UUIDs are explicitly single-use after expiry; no infinite-delay replay guarantee is claimed. Clock regressions extend rather than shorten protection. Cancellation while announcing a successor retains the high-water mark and predecessor cleanup ordering; cancellation before allocation no longer leaves a permanent zero-generation entry. Release remains idempotent and publishes `done` only after Agent-wide active/tombstone state is coherent.

RED: `go test ./internal/agent/rpc -run 'TestStreamCoordinator|TestCaptureHistoryCapacity' -count=1` failed on the missing retention/capacity APIs. After the initial GREEN, the new deterministic cancellation-window test failed with `cancellation left 1 permanent empty history entries`.

GREEN: the focused tests pass 100 completed Sessions with fake-clock reclamation, recent delayed-stale rejection, newer-generation continuation, safe capacity refusal, clock regression, cancellation, and 256 concurrent starts. `go test -race ./internal/agent/rpc -count=1` passed after both increments, including all prior cross-mode cleanup and stop-acknowledgment tests.

### R2 — real release compatibility identities: FIXED

`internal/buildinfo` is shared by both entrypoints. `hack/release-version.sh` reads the sole release source, `charts/kubecap/Chart.yaml` `appVersion: 0.1.0`. Make image builds and the e2e image entrypoint inject that value through ldflags. Both Dockerfiles require `KUBECAP_VERSION`; there is no silent image-level `dev` fallback, so development images must explicitly request `dev`. Plain local `go build` remains explicitly `dev`. Helm sets the same `KUBECAP_VERSION` on Server and Agent from `Chart.AppVersion`, with one coordinated optional `releaseVersion` override and a non-`dev` render guard. No new release number was invented.

RED: the shared buildinfo/real-handshake test failed on missing APIs, and chart assertions failed with `KeyError: KUBECAP_VERSION`. Static build assertions also proved the former Docker `dev` default was present.

GREEN: `go test ./internal/buildinfo ./internal/controller -run 'TestVersionFromEnvironmentMakesDevelopmentAndReleaseIdentityExplicit|TestAgentClientHandshakesSharedReleaseAndRejectsMixedMajor' -count=1 -v` passed actual mTLS matching-`0.1.0` and mixed-`0.1.0`/`1.0.0` handshakes. `go test -race ./internal/buildinfo ./internal/controller -count=1` passed. Injected Server and Linux Agent builds passed. `make -n build-images` printed `KUBECAP_VERSION=0.1.0` for both. A direct Docker build without the argument intentionally failed with the required-version message; this expected negative result is not a product failure.

On the preserved Kind cluster, both live workloads carried `KUBECAP_VERSION=0.1.0` and ordinary captures negotiated successfully. Changing only the Agent to `1.0.0` produced a real Session `Ready=False`, `reason=AgentIncompatible`, with message `incompatible Agent version "1.0.0"; Server version "0.1.0" requires the same release major`. The Agent was restored to `0.1.0` and the temporary policy removed. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.NROfIC/mixed-release.json`.

### R3 — process-wide PCAP export disk/concurrency bounds: FIXED

Every request still passes Origin/fetch-metadata, CSRF, authentication, `viewpayload`, namespace, store, and range validation before capacity acquisition. A process-wide scheduler defaults to two concurrent exports and fails additional requests immediately with 429 plus `Retry-After`. Atomic reservations cover the actual 24-byte PCAP header and 16-byte record header plus payload before each write, with a 1 GiB per-file cap and 2 GiB aggregate cap. Reservations remain held through response copy and are released exactly once after close/removal on success, capacity, iteration, creation, and per-file errors. No successful partial PCAP or completed audit is emitted on those failures. Production parses positive whole-byte quantities and rejects aggregate capacity below per-file capacity.

The chart mounts `/var/tmp/kubecap/exports` as a dedicated `emptyDir` with `sizeLimit: 2Gi`, exactly matching aggregate reservations. Server UID/GID/fsGroup 65532 and `OnRootMismatch` provide a non-root-writable mount. `server.exports.concurrency`, `spoolLimit`, `totalSpoolLimit`, and `tempDir` expose the configuration; custom rendering changes both process and volume totals together.

RED: resource tests failed on missing Router budget fields; chart tests failed on missing export environment/volume; the aggregate test then exposed missing `Retry-After`. The production configuration test failed before `exportSettingsFromEnvironment` existed.

GREEN: focused tests prove authorization returns 403 before capacity, fail-fast concurrency, exact aggregate reservation/rejection, per-file 413, reusable capacity, zero residual files/reservations after success and partial errors, and creation-failure cleanup. `go test -race ./internal/serverapi ./cmd/kubecap-server -count=1` passed, as did all existing export authorization/redaction/integrity tests. Helm assertions passed for default and custom capacities, non-root mount settings, and volume limits. Real Kind exports succeeded through the mounted volume, including the raw-disabled 409 and mixed-link 409 paths and tcpdump reading.

### R4 and M1 — visible Session health and honest rate defaults: FIXED

The TypeScript DTO now includes `transportLossUnknown`, `fallbackReason`, and typed conditions. The selected Session persistently renders actual capture mode, a prominent unknown-terminal-delivery warning stating that counters do not prove completeness, fallback reason, and Ready status/reason/message. Values clear only when a newly accepted server state explicitly changes them or an identity/namespace transition invalidates them. Login/logout clear old resources; namespace changes synchronously clear resources and invalidate deferred responses, preventing stale health from repopulating.

Policy rate fields now start empty with placeholders `1000 packets/s (finite default)` and `1048576 bytes/s (finite default)`. Help states that empty or zero omits the properties and applies finite Server defaults, and zero never disables throttling. Empty and explicit-zero submissions both omit `maxPacketsPerSecond` and `maxBytesPerSecond`; positive values remain emitted.

RED: four Session browser tests failed on missing unknown-loss/mode/fallback/Ready details and stale invalidation. Both finite-default form cases failed on missing placeholders and the old unlimited labeling.

GREEN: all 55 Vitest tests passed across seven files. `npm --prefix web run build` passed TypeScript and Vite and committed the refreshed `index-_-k4QZPQ.js` bundle. Both production-Router Playwright tests passed. A real Kind Playwright check selected a Session with persisted unknown transport state and observed the exact warning plus `Ready False · PodDeleted: Target Pod was deleted` and nonempty actual capture mode. Screenshot: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.NROfIC/ui-session-health.png`.

## Final remediation verification

- `go test ./...`, `go vet ./...`, and full `go test -race ./...` all passed after the final production increments. Relevant focused/race commands are listed above.
- `make helm-test` passed lint and all render assertions. All four entrypoints built; the Agent was built for the active Linux/arm64 target. `git diff --check` passed.
- `npm --prefix web test -- --run` passed 55/55, `npm --prefix web run build` refreshed dist, and `npm --prefix web run test:e2e` passed 2/2.
- Full default functional/security Kind command `KUBECAP_E2E_KEEP=1 bash tests/e2e/run.sh` passed in 258.031 seconds. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.NROfIC`. This includes rollout, eBPF protocols, forced libpcap, real fallback, hostNetwork rejection, exports, RBAC/CLI, HTTPS forwarding, Agent restart/TC cleanup, ClickHouse recovery, and tcpdump PCAP reading.
- Full default acceptance+overload command `KUBECAP_E2E_PERFORMANCE=1 bash tests/e2e/run.sh` passed in 2051.245 seconds on three-node Kind arm64 Linux 6.8. Acceptance was eligible/PASS: full 30m0.000498942s measurement, 8,251,346 live samples and equal ClickHouse accepted delta, zero normal-load drops, zero WebSocket gaps, zero future-dated samples, live p95 519.264417ms, max Server RSS 159,617,024 bytes, and no post-warmup monotonic growth. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.gCKU1u/performance-acceptance.json`.
- Overload was eligible/PASS at requested 90 seconds/50,000 pps. It recorded Agent queue=696, ingestion queue=260, ingestion write=24,815, outage drop delta=11,883, total drops=25,771, and matching independent/API/UI counters. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.gCKU1u/performance-overload.json`. Overload has no live recorder, so its zero live fields are not live-overload proof.
- To avoid external network stalls, the Kind builds used a read-only local proxy over the host's existing Go module cache and the previously downloaded identical pinned ingress-nginx v1.12.1 manifest. No test duration, rate, workload, assertion, or acceptance gate was changed. Earlier stopped/download-failed setup attempts are not counted as passes. The successful Kind runs cleaned up their clusters; the functional evidence directory and targeted screenshot/JSON were preserved before cleanup.

All requested kernel-matrix rows other than the executed arm64 Linux 6.8 Kind path remain NOT VERIFIED. Wireshark GUI/CLI remains NOT VERIFIED; only tcpdump was executed. The real ClickHouse integration package and real-cluster uninstall were not rerun in this final increment, so no new result is claimed for them. No B/C/D implementation is included.

## Integration defect remediation — Capture replay, linked identity, export invalidation

The clean base was `c555b0cb51988b621684507c34a9f5bb878fc3fb`. Implementation increments are `8dd02e1` (Capture start deadlines), `a9e64e4` (authoritative linked identity), `13198a2` (export epochs), and `ca50bde` (e2e fallback-image identity).

### Delayed Capture revival after tombstone expiry: FIXED

Versioned `CaptureRequest` protobuf field 14 is a `google.protobuf.Timestamp` Server-issued start deadline. The controller creates it with `time.Now()` only after the GetInfo compatibility handshake and immediately before the Capture RPC. Its five-minute TTL and the Agent's ten-minute maximum-future bound provide a documented clock-synchronization requirement of less than five minutes in either direction. The Agent rejects missing, malformed, expired, and unreasonably-future deadlines before request conversion or coordinator lookup/allocation. An expired delayed start therefore cannot recreate a reclaimed Session; fresh and newer-generation starts retain the existing monotonic arbitration, ten-minute bounded tombstones, capacity refusal, and cancellation behavior. StopCapture remains deadline-free because it cannot create state; unknown/expired Sessions still return FailedPrecondition without allocating history.

RED: the new replay/deadline tests initially did not compile because `StartDeadline` was absent. After regenerating the bindings, the delayed request restarted the completed engine and returned nil instead of DeadlineExceeded; missing/invalid/expired/future cases consulted stale state, and cancellation left history. The controller conversion test was RED on the missing issuance API and TTL.

GREEN: focused replay/deadline/stop/controller tests and real matching mTLS Capture handshakes passed. Full `go test ./internal/agent/rpc ./internal/controller` and `go test -race` for both packages passed. `go run github.com/bufbuild/buf/cmd/buf@v1.47.2 generate` refreshed the committed protobuf binding in place.

### Release identity describes actual binaries: FIXED

`buildinfo.LinkedVersion()` now returns only the ldflags-linked value; runtime `KUBECAP_VERSION` is ignored by both production entrypoints. Helm no longer injects `KUBECAP_VERSION`, and the chart's `releaseVersion` deployment knob/helper was removed. Docker still requires an explicit build argument. Make and the e2e entrypoint inject Chart.appVersion `0.1.0` by default and honor explicit build-time overrides. The secondary invalid-eBPF Agent image now receives the same e2e ldflags identity rather than depending on a Helm runtime override.

RED: the linked-identity test failed because the environment-aware API replaced the linked value. Helm assertions failed on the injected Server identity. After removing it, the real functional run RED at `TestAutoFallsBackToLibpcap`: the replacement Agent had actually been linked as `dev`, exposing the old harness's hidden reliance on runtime relabeling. A chart/build assertion for that secondary binary was also RED before `ca50bde`.

GREEN: buildinfo and actual mTLS matching/mixed-major tests passed, with a false runtime environment value present. Helm lint/render assertions cover cached/default tags and independently overridden `cached-old`/`independent-new` tags, require no runtime identity variable, and verify both normal and fallback e2e build identities. All four production entrypoints built. The subsequent clean Kind fallback test passed in 6.89 seconds.

On the preserved Kind cluster, a real Agent image linked as `1.0.0` produced `Ready=False`, `reason=AgentIncompatible` on both target Sessions with the exact message `incompatible Agent version "1.0.0"; Server version "0.1.0-e2e" requires the same release major`. Restoring the matching Agent returned both Sessions to `Ready=True` while the Server deliberately carried runtime `KUBECAP_VERSION=9.9.9`, proving the false environment identity was ignored. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.rUePxX/mixed-release.json` and `linked-release.json`.

### In-flight browser exports are epoch-invalidated: FIXED

A dedicated export request epoch is captured for every export and incremented by centralized login/logout identity invalidation, namespace changes, and explicit Session selection. Success, error, and finally paths all require both the auth generation and export epoch. Stale completions cannot create/click a download, set a message, or change pending state; a newer current export remains independent. API payload permission, CSRF, and Server-side authorization code was not changed.

RED: six delayed success/failure cases were run across namespace, Session, and logout. The namespace and Session success cases created stale object URLs; their failure cases repopulated `PCAP export failed` after the transition. All four were RED before the fix; the existing logout auth guard passed its two cases.

GREEN: all six cases plus old-identity relogin and current PCAP warning/download coverage passed. Full Vitest passed 61/61 across seven files. TypeScript/Vite production build passed and refreshed `web/dist`; both production-Router Playwright flows passed, including authorized PCAP and viewpayload denial behavior.

### Integration verification evidence

- `go test ./...`, `go vet ./...`, and full `go test -race ./...` passed. Focused changed-package race tests also passed. `make helm-test`, all four entrypoint builds, and `git diff --check` passed.
- Clean default functional/security `tests/e2e/run.sh` passed all selected tests in 266.512 seconds with a non-chart `KUBECAP_VERSION=0.1.0-e2e` build override. This includes rollout, eBPF HTTP/DNS/TCP/UDP, forced libpcap, real fallback, hostNetwork rejection, raw-disabled/mixed-link exports, RBAC/CLI, HTTPS forwarding, Agent restart/TC cleanup, ClickHouse recovery, and tcpdump PCAP reading. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e.rUePxX`.
- The earlier unreachable-proxy setup attempt and the functional attempt with the development-linked fallback Agent are not counted as passes. Only the clean 266.512-second run is functional evidence. The local read-only module proxy and previously downloaded pinned ingress manifest changed no test duration, workload, assertion, or acceptance gate.
- Full default acceptance+overload passed in 2051.538 seconds on three-node Kind arm64 Linux 6.8. Acceptance was eligible/PASS for the full 30m0.000476025s measurement: 8,769,006 live samples and equal ClickHouse accepted delta, zero normal-load drops, zero WebSocket gaps/read errors/future-dated samples, live p95 511.650917ms, maximum Server RSS 160,157,696 bytes, and no post-warmup monotonic growth. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e-final-fixes.LXF0hX/performance-acceptance.json`.
- Overload was eligible/PASS at requested 90 seconds/50,000 pps, with Agent queue=1,434, ingestion queue=259, ingestion write=27,265, outage drop delta=27,524, total drops=28,958, and matching independent/API/UI counters. Evidence: `/var/folders/p5/5yk3txnn3td6jb095qq42k0m0000gn/T/kubecap-e2e-final-fixes.LXF0hX/performance-overload.json`. Overload has no live recorder, so its zero live fields are not live-overload proof. The harness printed overall `PASS` and cleaned up its cluster.

Kernel-matrix rows other than the executed arm64 Linux 6.8 Kind path remain NOT VERIFIED. Wireshark GUI/CLI remains NOT VERIFIED; tcpdump successfully read the functional PCAP. The real ClickHouse integration package and real-cluster uninstall were not rerun in this increment, so no new result is claimed for them.

## Final current-review lifecycle and deferred-refresh races: FIXED

Reviewed clean base: `e64f58bb2a3b133b8f7278789c6a19165fb54bb1`. Implementation commit: `27280ececad70723bea809bdbca8376f88af881f` (`fix: preserve terminal capture delivery across controlled stops`). No delegation or push was used.

### Important 1 — pre-Info controlled stop: FIXED

`AgentClient.Capture` now accepts an optional stop registrar and publishes an idempotent controlled-stop handle immediately before Capture RPC issuance. The reconciler installs that handle before initial Info can block. Stop performs bounded remote `StopCapture` cleanup before local cancellation/connection teardown. Initial setup errors after possible RPC issuance always latch unknown transport loss, attempt cleanup, and retain the flag through reconnect and terminal Session status. A real mTLS gRPC regression withholds initial Info while the Agent has queued two packets, then verifies that StopCapture precedes local Capture cancellation, waits for engine release, and finishes with `Completed` plus `TransportLossUnknown=true`. Initial post-issuance failure without a stop is also cleaned up and remains unknown after reconnect.

RED evidence:

- `go test ./internal/controller -run '^TestInitialCaptureFailureAfterIssuanceCleansUpAndPersistsUnknownLoss$' -count=1` failed because remote cleanup was not attempted.
- As a negative control for the real race, only early stop registration was removed and `go test ./internal/controller -run '^TestPreInfoStopUsesRemoteCleanupAndPersistsUnknownLoss$' -count=1` failed with `local Capture was canceled before remote StopCapture`. Restoring registration made the same test pass; it also passed `-count=5`.

GREEN evidence: the real pre-Info and initial-failure tests pass, including the full controller package and focused race repetitions. A missing cleanup acknowledgment is separately asserted to retain unknown loss.

### Important 2 — terminal stream failures during controlled stop: FIXED

Terminal stream errors are classified and latched when received, before controlled cancellation can suppress them. Explicit Agent `transport delivery unknown (discarded=N)` results and genuine RPC/protocol/engine errors retain unknown loss even when StopCapture succeeds. Only cancellation-only local errors or the Agent's canonical post-accounting cancellation status are suppressed. Wrapped cancellation remains supported; joined cancellation plus a genuine cleanup failure is not suppressed. Coordinator-requested cancellation-only engine exits now use canonical Canceled status, while the existing engine-originated-cancellation-is-Internal assertions remain unchanged. Pump cancellation collapsing preserves explicit discarded-data and noncanonical terminal results.

RED evidence:

- `go test ./internal/controller -run '^TestControlledStopPreservesTerminalDeliveryFailures$' -count=1` failed for both Agent discarded data and genuine `Unavailable` stream failure with `transportLossUnknown=false`.
- `go test ./internal/agent/rpc -run '^TestStopCaptureMarksCancellationOnlyEngineExitAsExpectedCancellation$' -count=1` failed with Internal instead of canonical Canceled.
- The joined cancellation/cleanup-failure subtest was independently RED before recursive cancellation-only classification.

GREEN evidence: all controlled-stop table cases pass, including discarded data, genuine failure, expected and wrapped cancellation, joined genuine failure, and unavailable StopCapture acknowledgment. `TestAgentStreamStopPreservesDiscardedDataResult` uses real mTLS gRPC, forces a batch-send failure, and passed `-count=5` with `Unavailable` and `discarded=1` preserved. Ordered final ingestion/finalization code was not moved.

### Important 3 — deferred policy creation epoch: FIXED

Policy creation captures auth generation plus a monotonic namespace generation before `createPolicy`. Every actual namespace switch increments that generation synchronously, including away/back round trips. Deferred continuations cannot allocate a newest resource ticket or start old list requests. Resource refresh success/error paths revalidate both generations after their await, and PolicyForm success/error/finally paths revalidate their captured epoch before changing message, name, or pending state. Epoch changes clear stale form status and re-enable current submission. Existing export epochs and the normal create-then-refresh flow are unchanged.

RED evidence: `npm --prefix web test -- --run src/App.test.tsx -t 'invalidates deferred policy creation'` initially failed namespace success (old resource calls), namespace failure (stale form error), and logout/relogin success (old refresh under new auth). Added away/back success and failure cases were both RED when only namespace strings were compared.

GREEN evidence: all six deferred success/failure cases across namespace switch, namespace round trip, and logout/relogin pass; normal policy creation and standalone PolicyForm tests also pass.

### Auxiliary A — announced-successor StopCapture: FIXED

The coordinator now represents an announced waiting successor as an explicit cancellable pending generation. Announcement, StopCapture, abandonment, and activation linearize under the coordinator lock. Stopping a pending successor cancels it, prevents later activation, waits for pending termination and predecessor release, preserves stale rejection/tombstones, and retains bounded-history and no-duplicate-engine behavior.

RED: `go test ./internal/agent/rpc -run '^TestStreamCoordinatorStopCancelsAnnouncedSuccessorBeforeActivation$' -count=1` failed because generation 2 activated with nil error after StopCapture. The final synchronized test holds predecessor release until Stop has linearized.

GREEN: the direct concurrency regression, existing canceled-successor/stale/capacity/deadline tests, and cross-mode predecessor-cleanup tests pass, including three focused race repetitions.

### Verification at implementation commit

- `go test ./... -count=1` — PASS for every package, rerun after the final test additions.
- `go vet ./...` — PASS.
- `go test -race ./... -count=1` — PASS for every package, rerun after the final test additions.
- Focused controller and Agent RPC race regressions — PASS with `-count=3`; the final no-acknowledgment case also passed under `-race`.
- `make helm-test && go build ./cmd/...` — PASS; Helm lint/render assertions and all entrypoint builds succeeded. Helm emitted only existing kubeconfig-permission/icon warnings.
- `npm --prefix web test -- --run` — PASS, 67/67 tests in seven files.
- `npm --prefix web run build` — PASS (TypeScript and Vite); committed dist refreshed to `web/dist/assets/index-DlpRBMZD.js` and `web/dist/index.html`.
- `npm --prefix web run test:e2e` — PASS, both production-Router Playwright tests.
- `git diff --check` and staged diff check — PASS before implementation commit.
- Full default Kind functional/security run: `GOPROXY=http://192.168.5.2:18765 KUBECAP_E2E_KEEP=1 KUBECAP_E2E_ARTIFACTS=/tmp/kubecap-e2e-final-races-cache.SJZ52M bash tests/e2e/run.sh` — PASS in 269.186 seconds on the three-node arm64 Kind environment. It included rollout, eBPF HTTP/DNS/TCP/UDP, forced libpcap, real fallback, hostNetwork rejection, export conflicts, RBAC/CLI, HTTPS/localhost forwarding, Agent restart/TC cleanup, ClickHouse outage recovery, and tcpdump PCAP reading. Evidence: `/tmp/kubecap-e2e-final-races-cache.SJZ52M/e2e.txt`.
- Targeted Kind rerun against the preserved fixed deployment used `go test -tags=e2e ./tests/e2e -run '^(TestRolloutCreatesNewSession|TestAgentRestartCleansTCAndRestoresCapture|TestEBPFCapturesHTTPDNSTCPAndUDP|TestForcedLibpcapCapture)$' -count=1 -v -timeout 10m` with the evidence kubeconfig, ingress URLs, and CLI paths from the full run — PASS in 84.315 seconds.

The first Kind setup attempt (`/tmp/kubecap-e2e-final-races.RvyRKT`) stalled in external Go module downloads before cluster creation and was stopped; it is not counted as a test pass or failure. The successful build instead used a read-only Python HTTP server on `192.168.5.2:18765` over the host's existing public Go module download cache. No test duration, workload, assertion, release identity, or acceptance gate was changed.

### Default acceptance and overload: PASS

Against the preserved fixed deployment, the exact test invocation was `KUBECONFIG=/tmp/kubecap-e2e-final-races-cache.SJZ52M/kubeconfig KUBECAP_E2E_KUBECONFIG=/tmp/kubecap-e2e-final-races-cache.SJZ52M/kubeconfig KUBECAP_E2E_BASE_URL=https://localhost:18443 KUBECAP_E2E_INGRESS_URL=https://localhost:18443 KUBECAP_E2E_ARTIFACTS=/tmp/kubecap-e2e-final-races-cache.SJZ52M KUBECAP_E2E_CLI=/tmp/kubecap-e2e-final-races-cache.SJZ52M/kubecap KUBECAP_E2E_KUBECTL_CLI=/tmp/kubecap-e2e-final-races-cache.SJZ52M/kubectl-cap KUBECAP_E2E_PERFORMANCE=1 go -C /Users/fengcaiwen/GolandProjects/kubecap/.claude/worktrees/kubecap-ebpf-implementation test -tags=e2e ./tests/e2e -run 'TestPerformanceAcceptance|TestPerformanceOverload' -count=1 -v -timeout 75m`. It was launched from the repository root in a detached shell solely to accommodate the 30-minute measurement; no duration, rate, workload, or assertion override was supplied.

- Overall command exit status `0` in 2041.572 seconds; `TestPerformanceAcceptance` PASS in 1941.92 seconds and `TestPerformanceOverload` PASS in 99.21 seconds. Output: `/tmp/kubecap-e2e-final-races-cache.SJZ52M/performance.txt`; recorded status: `performance.status` containing `0`.
- Acceptance is eligible/PASS for the full `30m0.000961817s`: 8,911,340 live packets and equal ClickHouse accepted delta, zero normal-load/internal-queue drops, zero live gap events/WebSocket gaps/read errors/future-dated samples, live p95 `511.616751ms`, maximum Server RSS 160,579,584 bytes, no post-warmup monotonic growth, and matching independent/API/UI counters. Evidence: `/tmp/kubecap-e2e-final-races-cache.SJZ52M/performance-acceptance.json`.
- Overload is eligible/PASS at requested `1m30s`/50,000 pps, with Agent queue=1,702, ingestion queue=260, ingestion write=29,107, outage drop delta=29,367, total drops=31,069, ten new outage write failures, and matching independent/API/UI counters plus query-visible recovery for both Sessions. Evidence: `/tmp/kubecap-e2e-final-races-cache.SJZ52M/performance-overload.json`. This overload scenario has no live recorder, so no live-overload claim is made.
- After the reports completed, `bash tests/e2e/run.sh --cleanup` deleted all three disposable Kind nodes. Evidence files remain preserved. The temporary read-only module proxy was stopped.

### Additional verification limitation and evidence boundaries

`npm --prefix web run test:api` was additionally attempted and failed in unchanged reviewed-base files: `web/src/api.test.mjs:37` calls `arrayBuffer()` on the returned `PCAPExport` object rather than `PCAPExport.blob`. `web/src/api.ts` and `web/src/api.test.mjs` are byte-identical to `e64f58b`; this pre-existing fixture failure is not a regression from this increment and was not changed as unrelated scope. The required Vitest, Playwright, TypeScript, and production build checks all pass.

Only the executed arm64 Kind/Linux environment is verified here. Every other requested kernel/architecture matrix row remains NOT VERIFIED. Wireshark GUI/CLI remains NOT VERIFIED; tcpdump successfully read the functional PCAP. No real-cluster uninstall or new real ClickHouse integration-package claim is added.
