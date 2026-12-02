# Kind end-to-end and performance verification

The harness creates a disposable three-node Kind cluster (one control plane and two workers), builds or loads host-architecture images, deploys ingress-nginx and KubeCAP with demo ClickHouse using the selected Helm or CLI installer, and applies static-Go workloads whose images contain no shell. The `web` Deployment and `db` StatefulSet receive HTTP, DNS, TCP, and UDP traffic. Additional policies exercise eBPF, libpcap, validation, RBAC, rollout following, Agent cleanup, raw-packet authorization, PCAP export, and storage outages.

## Prerequisites

- Linux-capable Docker with sufficient CPU, memory, and disk for three Kubernetes nodes and ClickHouse
- Go 1.24 or newer, Kind, kubectl, Helm 3, OpenSSL, curl, and tcpdump on the host; run.sh fails before provisioning if tcpdump is absent
- Performance/UI evidence additionally requires Node.js, locked web dependencies (`npm --prefix web ci`), and Playwright Chromium (`npx --prefix web playwright install chromium`); run.sh launches Chromium before provisioning
- Network access to pull the pinned Kind node, ingress-nginx, ClickHouse, and Go base images
- eBPF requires a Linux host kernel with BTF and the capabilities documented in the main README. Docker Desktop runs the tests in its Linux VM; that is not a substitute for the kernel matrix.

## Functional run

```bash
bash tests/e2e/run.sh
```

The script refuses to overwrite an existing cluster of the same name. It writes a kubeconfig, test output, resource snapshots, events, and component logs to a temporary evidence directory. A failed run preserves the cluster, namespaces, and evidence for debugging. A successful run deletes the cluster unless `KUBECAP_E2E_KEEP=1` is set.

```bash
# Preserve a successful cluster.
KUBECAP_E2E_KEEP=1 bash tests/e2e/run.sh

# Explicitly remove the cluster after inspection.
bash tests/e2e/run.sh --cleanup

# Use an alternate cluster name and evidence directory.
KUBECAP_E2E_CLUSTER_NAME=kubecap-e2e-ci \
KUBECAP_E2E_ARTIFACTS=/tmp/kubecap-e2e-ci \
  bash tests/e2e/run.sh

# Exercise the embedded-chart CLI installer instead of standalone Helm.
KUBECAP_E2E_INSTALLER=cli bash tests/e2e/run.sh
```

For an already configured environment, tests deliberately fail rather than silently using a developer's current Kubernetes context unless `KUBECAP_E2E_KUBECONFIG` is set:

```bash
KUBECAP_E2E_KUBECONFIG=/path/to/e2e-kubeconfig \
KUBECAP_E2E_ARTIFACTS=/path/to/evidence \
KUBECAP_E2E_BASE_URL=https://localhost:18443 \
KUBECAP_E2E_CLI=/path/to/kubecap \
KUBECAP_E2E_KUBECTL_CLI=/path/to/kubectl-cap \
  go test -tags=e2e ./tests/e2e -run TestRolloutCreatesNewSession -v
```

The direct-run evidence directory must contain the generated `ingress-cert.pem`; alternatively set `KUBECAP_E2E_INGRESS_CA` to the CA file. The CLI paths and explicit kubeconfig prevent accidental use of unrelated binaries or a developer's current cluster.

## Performance acceptance

The performance tests are excluded from the normal functional run. The opt-in command provisions a fresh cluster and runs the 30-minute ten-Session, aggregate-5000-packet/s acceptance scenario followed by a bounded-overload scenario:

```bash
KUBECAP_E2E_PERFORMANCE=1 KUBECAP_E2E_KEEP=1 bash tests/e2e/run.sh
```

The measured scenario uses approximately 1 KiB UDP payloads. The WebSocket recorder runs as a static-Go no-shell Pod inside the Kind Linux VM, so packet and receipt timestamps use the same kernel clock. Every production WebSocket is connected before readiness; an explicit control request provides a shared start, and the result records the actual full collection interval and per-Session coverage. Live delivery uses bounded batches of at most 64 packets while retaining the configured event queue and ordered gap semantics. Capture timestamps later than receipt are counted and accompanied by bounded diagnostic examples; they are never clamped, discarded, or offset-adjusted.

The same ten Session IDs must remain Running at unchanged generations at warmup, start, throughout measurement, and end. Settled traffic-free counter boundaries reconcile independent Agent RPC and ingestion metric deltas with Session/API values and real Playwright-rendered UI counters. The report includes offered and captured rates, actual queue capacity and sampled occupancy, per-component drops, ClickHouse accepted records, and real write calls/attempts/retries. Overload takes a pre-outage baseline, requires a new outage drop delta and failed storage attempts, then requires increased `Written` and query-visible post-recovery traffic for every Session; generation changes are not used as retry evidence. Acceptance also requires zero internal queue drops and exact reconciliation of every reported drop; accurately counted non-queue kernel/reader losses are not subject to an additional zero-total requirement. Acceptance separately requires zero recorder gap events and per-Session WebSocket gap deltas, live samples exactly matching the persisted packet delta, live p95 at most two seconds, Server maximum RSS at most 2 GiB, and no monotonic post-warmup memory growth. A skipped, interrupted, or failed run is NOT VERIFIED; there is no inferred pass.

For local diagnostics only, the duration, warmup, and rate can be overridden with `KUBECAP_E2E_PERF_DURATION`, `KUBECAP_E2E_PERF_WARMUP`, and `KUBECAP_E2E_PERF_PPS`. Nonqualifying acceptance settings write `performance-smoke.json` with `verificationStatus: NOT VERIFIED`, separate from `performance-acceptance.json`; smoke measurements cannot pass acceptance, and run.sh prints NOT VERIFIED even when the smoke measurements themselves pass. The workflow prints PASS only for eligible passing acceptance and default overload evidence. Default overload is exactly 90 seconds at a requested target of 50000 captured packets/s. `KUBECAP_E2E_PERF_OVERLOAD_DURATION` and `KUBECAP_E2E_PERF_OVERLOAD_PPS` are diagnostic overrides: the report records both requested values, and any nondefault value produces `overloadEligible: false`, `overloadPass: false`, and `verificationStatus: NOT VERIFIED`. Such a run cannot make run.sh print PASS even when every measured overload failure/recovery assertion passes.

## Kernel matrix

See [kernel-matrix.md](kernel-matrix.md). Each Linux 5.8, 5.15, 6.1, and 6.6 row requires separate amd64 and arm64 execution with BTF enabled. Unexecuted rows remain NOT VERIFIED.

## Cleanup and troubleshooting

- `bash tests/e2e/run.sh --cleanup` is the only command that removes a failed or preserved cluster.
- Inspect the printed evidence directory before cleanup. It includes previous container logs after crashes.
- If an image cannot execute, confirm that `docker image inspect` and the Kind nodes have the same architecture.
- If no eBPF Session becomes ready, inspect Agent logs, `/sys/kernel/btf/vmlinux` on the nodes, capabilities, and the kernel matrix. `auto` can fall back to libpcap; an explicit `ebpf` policy does not silently change modes.
- Ingress is tested at `https://localhost:18443` with the generated one-day test CA. The test certificate is not suitable for production.
