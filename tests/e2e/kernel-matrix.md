# eBPF kernel verification matrix

Every row requires a real VM or bare-metal Linux host matching the requested kernel and architecture. A different host kernel, a skipped test, a compile-only check, or a container run is **not** a pass.

Run on each host from the repository root:

```bash
set -euo pipefail
uname -a
uname -m
test -r /sys/kernel/btf/vmlinux && echo 'BTF: available' || echo 'BTF: unavailable'
KUBECAP_EBPF_TEST=1 go test ./internal/agent/ebpf -run 'TestVethCapture|TestStaleFilterCleanup' -count=1 -v 2>&1 | tee agent-ebpf-tests.txt
if grep -q 'no tests to run' agent-ebpf-tests.txt; then
  printf 'kernel-matrix command ran no tests: Agent eBPF\n' >&2
  exit 1
fi
# With the matching Kind cluster and capture workload configured:
KUBECAP_E2E_KUBECONFIG="$PWD/e2e-kubeconfig" go test -tags=e2e ./tests/e2e -run 'TestEBPFCapturesHTTPDNSTCPAndUDP|TestForcedLibpcapCapture' -count=1 -v 2>&1 | tee kind-capture-tests.txt
if grep -q 'no tests to run' kind-capture-tests.txt; then
  printf 'kernel-matrix command ran no tests: Kind capture\n' >&2
  exit 1
fi
```

Record the complete commands and output, including failures. `KUBECAP_EBPF_TEST=1` deliberately enables privileged tests; do not run it on a shared production host.

| Linux kernel | Architecture | BTF | `uname -a` | Agent eBPF tests | Kind capture | Result |
| --- | --- | --- | --- | --- | --- | --- |
| 5.8 | amd64 | Required; not checked | NOT EXECUTED | NOT EXECUTED | NOT EXECUTED | **NOT VERIFIED** |
| 5.8 | arm64 | Required; not checked | NOT EXECUTED | NOT EXECUTED | NOT EXECUTED | **NOT VERIFIED** |
| 5.15 | amd64 | Required; not checked | NOT EXECUTED | NOT EXECUTED | NOT EXECUTED | **NOT VERIFIED** |
| 5.15 | arm64 | Required; not checked | NOT EXECUTED | NOT EXECUTED | NOT EXECUTED | **NOT VERIFIED** |
| 6.1 | amd64 | Required; not checked | NOT EXECUTED | NOT EXECUTED | NOT EXECUTED | **NOT VERIFIED** |
| 6.1 | arm64 | Required; not checked | NOT EXECUTED | NOT EXECUTED | NOT EXECUTED | **NOT VERIFIED** |
| 6.6 | amd64 | Required; not checked | NOT EXECUTED | NOT EXECUTED | NOT EXECUTED | **NOT VERIFIED** |
| 6.6 | arm64 | Required; not checked | NOT EXECUTED | NOT EXECUTED | NOT EXECUTED | **NOT VERIFIED** |

## Current execution scope

No requested kernel-matrix VM was available when this matrix was authored. Consequently every matrix row remains NOT VERIFIED. A Kind result on another kernel is recorded separately in the Task 18 evidence report and must not be copied into these rows as a pass.
