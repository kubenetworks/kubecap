# KubeCAP

KubeCAP continuously captures packets from Kubernetes Deployments and StatefulSets, follows workload rollouts, decodes HTTP/1.1 and DNS alongside TCP/UDP metadata, streams live traffic to a web analyzer, and stores queryable history in ClickHouse. Authorized users can export standard PCAP files for Wireshark or tcpdump.

The authoritative as-built specification is [docs/technical-spec.md](docs/technical-spec.md), with [20 detailed module and lifecycle volumes](docs/technical-spec/README.md).

The platform consists of:

- a single-replica **Server** that reconciles CapturePolicies and CaptureSessions, authenticates Kubernetes bearer tokens, authorizes namespace access, serves the React UI and REST/WebSocket APIs, and writes ClickHouse;
- a same-node Linux **Agent DaemonSet** that discovers container network namespaces and captures with eBPF TC or libpcap;
- **ClickHouse** for packet metadata, decoded messages, and optional raw packets.

Capture is continuous rather than a one-shot `kubectl sniff` command. A replacement Pod UID produces a new CaptureSession and generation, so a rollout remains visible without silently attaching old identity to new traffic.

## Requirements and support boundaries

- Kubernetes with Linux nodes. Agents are Linux-only; Windows and hostNetwork Pods are unsupported.
- eBPF requires a compatible kernel, BTF at `/sys/kernel/btf/vmlinux`, and the Agent capabilities installed by the chart. See the [kernel matrix](tests/e2e/kernel-matrix.md) before treating a kernel/architecture combination as verified.
- A reachable ClickHouse native-protocol DSN. The optional embedded ClickHouse is a single-replica demo, not a highly available production database. Its default user is unauthenticated and relies on the included NetworkPolicy; use authenticated external ClickHouse for production.
- kubectl and Helm 3 for Helm installation, or Go 1.24+ to build the CLI from source.
- The Agent runs as root with hostPID, hostNetwork (required for host TC/netlink), and explicit capabilities. It is not privileged by default and does not mount host root. Its mTLS gRPC port listens on the node network. Granting `agent.privileged=true` increases host access and must be a conscious cluster-security decision.
- The Agent uses the reviewed `Localhost` seccomp profile `kubecap/kubecap-agent.json`, based on Moby v27.5.1 with capability-gated `setns`, BPF, and perf operations. Before rollout, install `charts/kubecap/files/kubecap-agent-seccomp.json` as `/var/lib/kubelet/seccomp/kubecap/kubecap-agent.json` on every eligible node (or install the equivalent profile through your node configuration system). The Kind acceptance harness does this automatically on disposable nodes.

## Quickstart from a clean checkout

These commands install into `kubecap-system` and capture a workload in `shop`. Set `KUBECONFIG` to the intended test cluster first; the CLI never guesses a different context.

```bash
git clone https://github.com/kubenetworks/kubecap.git
cd kubecap
make build-cli

# Required once per node for the Agent's reviewed Localhost seccomp profile.
sudo install -D -m 0644 charts/kubecap/files/kubecap-agent-seccomp.json \
  /var/lib/kubelet/seccomp/kubecap/kubecap-agent.json

# Demo only. For production, omit clickhouse.embedded.enabled and set clickhouse.dsn.
bin/kubecap install --namespace kubecap-system \
  --set clickhouse.embedded.enabled=true

kubectl create namespace shop --dry-run=client -o yaml | kubectl apply -f -
kubectl -n shop create deployment web --image=nginx:1.27
```

### Create a capture identity and policy

Authorization uses namespaced custom verbs on core `pods`: `capture`, `viewtraffic`, and `viewpayload`. The Server performs TokenReview and SubjectAccessReview; it does not accept a Kubernetes token as a permanent UI session or retain it as the session cookie.

```bash
kubectl -n shop create serviceaccount capture
kubectl -n shop create role capture --verb=capture --resource=pods
kubectl -n shop create rolebinding capture --role=capture --serviceaccount=shop:capture
kubectl -n shop create token capture --duration=1h > /tmp/kubecap-capture.token
chmod 600 /tmp/kubecap-capture.token

cat > /tmp/kubecap-policy.yaml <<'YAML'
apiVersion: kubecap.io/v1alpha1
kind: CapturePolicy
metadata:
  name: web
  namespace: shop
spec:
  workloadRef:
    kind: Deployment
    name: web
  captureMode: auto
  interface: any
  snapLen: 2048
  storeRaw: true
  maxPacketsPerSecond: 1000
  maxBytesPerSecond: 1048576
YAML

# The policy file supplies the target namespace. The default platform namespace
# kubecap-system is used for the temporary localhost port-forward.
bin/kubecap policy apply \
  --token-file /tmp/kubecap-capture.token -f /tmp/kubecap-policy.yaml
kubectl -n shop get capturepolicies,capturesessions
```

`auto` prefers eBPF and reports a reason when it falls back to libpcap. Explicit `ebpf` never silently changes mode. For a forced fallback comparison, set `captureMode: libpcap`.

### Open the UI and log in

Create a user that can view traffic and payloads. `viewpayload` alone does not imply `viewtraffic`, so grant both.

```bash
kubectl -n shop create serviceaccount analyst
kubectl -n shop create role analyst \
  --verb=viewtraffic --verb=viewpayload --resource=pods
kubectl -n shop create rolebinding analyst --role=analyst \
  --serviceaccount=shop:analyst
kubectl -n shop create token analyst --duration=1h > /tmp/kubecap-analyst.token
chmod 600 /tmp/kubecap-analyst.token

bin/kubecap web --namespace kubecap-system
# Equivalent kubectl plugin, after installing bin/kubectl-cap on PATH as kubectl-cap:
# kubectl cap web --namespace kubecap-system
```

Both commands bind only numeric loopback (`127.0.0.1`) and print the selected URL. Open that URL, choose **Token login**, and paste the analyst token. The Server exchanges it for opaque, expiring, HttpOnly session and CSRF cookies. Do not send tokens in URLs or commit token files.

Generate traffic and follow a rollout:

```bash
kubectl -n shop run curl --rm -i --image=curlimages/curl:8.12.1 --restart=Never -- \
  -sS http://web/ >/dev/null
kubectl -n shop rollout restart deployment/web
kubectl -n shop rollout status deployment/web
kubectl -n shop get capturesessions -o wide
```

Select the active Session in the UI. The old UID becomes completed and the replacement Pod receives its own Session; live analysis follows the selected new Session. WebSocket reconnect performs bounded, generation-aware HTTP reconciliation of persisted packets. If terminal Agent transport delivery cannot be reconciled after an uncontrolled disconnect, Session status sets `transportLossUnknown` instead of claiming zero loss.

### Export PCAP

With raw storage enabled, select a Session and time range in the UI and choose PCAP export. Open the downloaded file in Wireshark, or verify it from a shell:

```bash
tcpdump -nn -r kubecap-session.pcap
```

Export requires `viewpayload`; `viewtraffic` receives redacted details and cannot export raw packets. Raw-disabled captures retain metadata/messages but return HTTP 409 when no raw packets exist. A range containing different metadata or raw link types returns HTTP 409; narrow it to one capture generation. The UI persistently reports missing-packet and truncation warnings after download. Export is assembled from one metadata/raw snapshot before HTTP success is committed, and no text summary is appended to the PCAP body. Two exports may run concurrently by default, with a 1 GiB per-file cap and 2 GiB process-wide atomic temporary-byte reservations; saturation returns 429 with `Retry-After`, and every partial/error path removes its spool and releases reservations. The chart mounts a non-root-writable `emptyDir` whose `sizeLimit` equals the aggregate 2 GiB budget. `server.exports.concurrency`, `spoolLimit`, `totalSpoolLimit`, and `tempDir` expose the limits; the Server rejects an aggregate limit below the per-file limit.

## Standalone Helm installation

The CLI embeds the same chart available at `charts/kubecap`.

```bash
# Demo ClickHouse:
helm upgrade --install kubecap charts/kubecap \
  --namespace kubecap-system --create-namespace \
  --set clickhouse.embedded.enabled=true

# External ClickHouse (TLS and authentication depend on the DSN/Secret):
helm upgrade --install kubecap charts/kubecap \
  --namespace kubecap-system --create-namespace \
  --set clickhouse.dsn='tcp://clickhouse.database.svc:9000/kubecap' \
  --set clickhouse.credentialsSecret=clickhouse-credentials
```

The credentials Secret contains `username` and `password` keys. `make build-images` injects `Chart.yaml` `appVersion` (`0.1.0`) into both binaries with ldflags; the e2e image build uses the same default and honors an explicit `KUBECAP_VERSION` build override. Helm never overrides identity at runtime: `GetInfo` reports the release linked into each actual image, so cached `latest` images and independently selected tags cannot be relabeled by chart intent. A plain local `go build` intentionally retains the explicit `dev` identity; development endpoints negotiate only with the identical development string, while released mixed majors fail before capture with an `AgentIncompatible` Session condition. Capture start RPCs carry Server-issued five-minute deadlines; Server and Agent clocks must be synchronized within five minutes, and delayed starts are rejected before capture history is consulted. The chart refuses Server replica counts other than one. Embedded ClickHouse uses a StatefulSet and PVC. Standalone `helm uninstall` follows Helm's normal `crds/` retention behavior. `kubecap uninstall` additionally deletes only `capturepolicies.kubecap.io` and `capturesessions.kubecap.io` after successful release removal, removing stale capture intent without deleting ClickHouse resources or StatefulSet-created PVC data. Review and migrate retained data explicitly.

Useful operations:

```bash
bin/kubecap status --namespace kubecap-system
bin/kubecap uninstall --namespace kubecap-system --yes
helm lint charts/kubecap
```

## HTTPS Ingress

Terminate TLS at an Ingress controller and use an HTTPS origin. Do not expose the plain HTTP Service directly to untrusted networks.

```bash
kubectl -n kubecap-system create secret tls kubecap-ingress-tls \
  --cert=fullchain.pem --key=privkey.pem
helm upgrade --install kubecap charts/kubecap --namespace kubecap-system \
  --set clickhouse.dsn='tcp://clickhouse.database.svc:9000/kubecap' \
  --set ingress.enabled=true \
  --set ingress.className=nginx \
  --set ingress.host=kubecap.example.com \
  --set ingress.tlsSecret=kubecap-ingress-tls
```

The chart sets the allowed origin to `https://kubecap.example.com` and marks cookies Secure for the TLS-terminating proxy path. It rejects `ingress.tls=false`. The default NetworkPolicy admits web traffic from conventional ingress-nginx namespace/Pod labels; set `networkPolicy.ingressNamespaceSelector`, `ingressPodSelector`, or `allowCIDRs` for another topology.

For policy commands, `--namespace` is always the capture target and `--platform-namespace` selects the port-forward Service (default `kubecap-system`). Install, status, web, and uninstall also accept the new flag; their historical `--namespace` usage remains an alias when the explicit platform flag is absent. Direct Server URLs need no port-forward; for a privately signed Server certificate, add `--certificate-authority /path/to/ca.pem`, which is used for both Kubernetes and the direct policy Server connection.

```bash
bin/kubecap policy list --platform-namespace kubecap-system \
  --namespace shop --token-file /tmp/kubecap-analyst.token
bin/kubecap policy delete web --platform-namespace kubecap-system \
  --namespace shop --token-file /tmp/kubecap-capture.token
```

Without Ingress, use `kubectl -n shop get capturepolicies` and `kubectl -n shop delete capturepolicy web`, or apply a policy document through the CLI's loopback forward as shown in the quickstart.

## Capture configuration

| Field | Behavior |
| --- | --- |
| `workloadRef` | Names a Deployment or StatefulSet in the policy namespace. Each matching non-hostNetwork Pod gets a CaptureSession. |
| `captureMode` | `auto` (default), `ebpf`, or `libpcap`. |
| `interface` | Default `any`. eBPF requires `any`; other values select/require libpcap. |
| `filter` | Structured protocol, CIDR, and port filters. |
| `bpfFilter` | libpcap filter. Explicit eBPF rejects it; use structured filters with eBPF. |
| `snapLen` | Default 2048; zero means full packet for libpcap. eBPF requires nonzero, at most 2048. |
| `storeRaw` | Default true. False stores metadata/messages without raw packet bytes. |
| `maxPacketsPerSecond`, `maxBytesPerSecond` | Per-Session agent rate limits; excess traffic is counted as dropped. |

Defaults also include an ingestion queue of 10000 packets, ClickHouse batches of up to 5000 packets every 500 ms, a live client queue of 256 events, one Server-global 512 MiB reassembly reservation budget, metadata TTL of 168 hours, and raw TTL of 24 hours. Agent generation history retains at most 4,096 completed Sessions for a ten-minute delayed-RPC replay-shield window; it rejects new Session IDs at capacity rather than dropping unexpired protection, and CaptureSession UUIDs must never be reused after expiry. Auth sessions, CSRF state, SAR cache entries, login windows, and browser recovery are bounded and expiry-swept. Login defaults to 10 attempts/minute per peer and 100/minute process-wide; `server.loginPerPeerPerMinute` and `server.loginGlobalPerMinute` are explicit positive overrides for controlled environments, not a default disable switch. Tune resources and retention for the actual workload; these defaults are not a capacity guarantee.

CaptureSession status reports phase, capture mode, fallback reason, immutable Pod identity, generation, and received/written/dropped counters. Drops include agent rate/ring-buffer/queue loss and ingestion/write/abandonment loss. An outage is visible in status rather than being presented as lossless capture.

## Security notes

- Server and Agent use chart-managed mutual TLS with fixed SPIFFE URI identities. Certificate and CA rotation are staged so mixed old/new identities retain trust during rollout.
- Login requires an explicit allowed Origin before TokenReview; browsers supply it on POST and both CLI entrypoints send the selected Server's actual HTTP(S) origin, including numeric loopback port-forwards. Mutating calls additionally require CSRF. Origin-less browser export GETs remain denied unless same-origin Referer/fetch metadata and CSRF all validate. Login/logout cookies are SameSite=Strict and Secure on HTTPS/Ingress paths.
- Namespace authorization is fail-closed. `capture` permits policy mutation, `viewtraffic` permits redacted traffic, and `viewpayload` permits full details/PCAP export.
- The separate admin metrics listener binds to the Server Pod IP. NetworkPolicy isolates Server, Agent, and embedded ClickHouse ports; remember that some CNIs treat hostNetwork Pods differently, so Agent mTLS remains mandatory.
- Tokens, payload bytes, and full sensitive headers must not appear in audit events. Protect ClickHouse and retained PVCs as packet payload storage.
- The demo ClickHouse and one-Server architecture are availability limitations, not production HA claims.

## Verification and performance evidence

```bash
go test -race ./...
go test -tags=integration ./...
go build ./cmd/kubecap ./cmd/kubectl-cap ./cmd/kubecap-server ./cmd/kubecap-agent
helm lint charts/kubecap
bash tests/e2e/run.sh
```

The [e2e guide](tests/e2e/README.md) describes the three-node Kind environment, evidence preservation, HTTPS Ingress, no-shell static-Go workloads, and cleanup. The performance harness is opt-in because its acceptance run lasts 30 minutes, uses ten Sessions at an aggregate target of 5000 captured packets/s with approximately 1 KiB packets, and records live p95, Server RSS, memory trend, and drop-counter reconciliation. Overload separately checks bounded loss and recovery. Unexecuted, interrupted, or overridden runs are NOT VERIFIED, never implicit passes. The requested Linux 5.8/5.15/6.1/6.6 amd64/arm64 results are tracked independently in the [kernel matrix](tests/e2e/kernel-matrix.md).

## Troubleshooting

### No Session or no packets

```bash
kubectl -n shop describe capturepolicy web
kubectl -n shop get capturesessions -o yaml
kubectl -n kubecap-system logs deployment/kubecap-server
kubectl -n kubecap-system logs daemonset/kubecap-agent
kubectl get pods -A -o wide
```

Confirm that the target has a Running container, is not hostNetwork, and has a Ready Agent on the same node. Check that traffic actually traverses the target Pod and that structured filters/rate limits permit it. Metadata can remain visible after raw retention expires.

### eBPF fails or falls back

Inspect `status.captureMode` and `status.fallbackReason`. Verify `/sys/kernel/btf/vmlinux`, architecture-specific BPF objects, hostPID, hostNetwork, and Agent capabilities. Explicit `ebpf` rejects `bpfFilter`, non-`any` interfaces, and unsupported snap lengths; choose a valid eBPF configuration or explicitly use libpcap. A fallback is not a kernel-matrix pass.

### Agent restart or stale TC attachments

Check that a replacement same-node Agent is Ready and that the Session advances generation and resumes receiving packets. The e2e Agent-restart test records TC filters before and after restart. Do not delete arbitrary host qdiscs as a first response; collect the Session, Agent logs, and `tc filter show` output first.

### ClickHouse is unavailable

Server readiness fails while the database is unavailable. Ingestion queues are bounded; loss is reported through Session/API counters rather than hidden. Restore ClickHouse, wait for readiness, and inspect received/written/dropped values. Embedded ClickHouse logs and PVC health are available with:

```bash
kubectl -n kubecap-system logs statefulset/kubecap-clickhouse
kubectl -n kubecap-system get pvc
```

### Ingress, cookies, or port-forwarding fails

Use the exact configured HTTPS host in Origin and login URLs, ensure the TLS Secret exists, and confirm the NetworkPolicy matches the actual ingress controller. `kubecap web` and `kubectl cap web` listen only on `127.0.0.1`; firewall/VPN software can still intercept local ports. For policy list/delete without Ingress, use kubectl as documented above because the workload and platform namespaces differ.

### Kind nodes cannot pull images through a loopback proxy

A host proxy such as `http://127.0.0.1:7890` is not reachable at that address from a Kind node container. `run.sh` removes proxy variables during cluster creation by default. If your environment deliberately uses a node-reachable proxy, set `KUBECAP_E2E_KIND_PROXY=1` and configure the proxy address for the node network.

### PCAP is rejected

Use `viewpayload`, enable raw storage before traffic occurs, and select a nonempty time range. HTTP 404 means no matching metadata, HTTP 409 can mean no raw bytes or mixed link types, and the coverage headers identify gaps/truncation. Narrow mixed eBPF/libpcap history by `generation`. Validate bytes with `tcpdump -nn -r file.pcap` before investigating Wireshark preferences.
