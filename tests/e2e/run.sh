#!/usr/bin/env bash
set -Eeuo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
RELEASE_VERSION=${KUBECAP_VERSION:-$("$ROOT/hack/release-version.sh")}
CLUSTER_NAME=${KUBECAP_E2E_CLUSTER_NAME:-kubecap-e2e}
ARTIFACTS=${KUBECAP_E2E_ARTIFACTS:-$(mktemp -d "${TMPDIR:-/tmp}/kubecap-e2e.XXXXXX")}
KEEP=${KUBECAP_E2E_KEEP:-0}
PERFORMANCE=${KUBECAP_E2E_PERFORMANCE:-0}
SKIP_BUILD=${KUBECAP_E2E_SKIP_BUILD:-0}
INGRESS_MANIFEST=${KUBECAP_E2E_INGRESS_MANIFEST:-https://raw.githubusercontent.com/kubernetes/ingress-nginx/controller-v1.12.1/deploy/static/provider/kind/deploy.yaml}
INGRESS_CONTROLLER_IMAGE=${KUBECAP_E2E_INGRESS_CONTROLLER_IMAGE:-registry.k8s.io/ingress-nginx/controller:v1.12.1}
INGRESS_CERTGEN_IMAGE=${KUBECAP_E2E_INGRESS_CERTGEN_IMAGE:-registry.k8s.io/ingress-nginx/kube-webhook-certgen:v1.5.2}
CLICKHOUSE_IMAGE=${KUBECAP_E2E_CLICKHOUSE_IMAGE:-clickhouse/clickhouse-server:25.8}
mkdir -p "$ARTIFACTS"
ARTIFACTS=$(cd "$ARTIFACTS" && pwd)

usage() {
  printf 'Usage: bash tests/e2e/run.sh [--cleanup]\n'
  printf 'Environment: KUBECAP_E2E_KEEP=1 preserves a successful cluster; KUBECAP_E2E_PERFORMANCE=1 runs 30-minute performance acceptance.\n'
}

performance_disposition() {
  if [[ $PERFORMANCE != 1 ]]; then
    printf 'PASS\n'
  elif [[ -f $ARTIFACTS/performance-acceptance.json && -f $ARTIFACTS/performance-overload.json ]] &&
    grep -Eq '"acceptancePass"[[:space:]]*:[[:space:]]*true' "$ARTIFACTS/performance-acceptance.json" &&
    grep -Eq '"overloadEligible"[[:space:]]*:[[:space:]]*true' "$ARTIFACTS/performance-overload.json" &&
    grep -Eq '"overloadPass"[[:space:]]*:[[:space:]]*true' "$ARTIFACTS/performance-overload.json"; then
    printf 'PASS\n'
  else
    printf 'NOT VERIFIED\n'
  fi
}

if [[ ${1:-} == --performance-disposition ]]; then
  performance_disposition
  exit 0
elif [[ ${1:-} == --cleanup ]]; then
  kind delete cluster --name "$CLUSTER_NAME"
  exit 0
elif [[ $# -ne 0 ]]; then
  usage >&2
  exit 2
fi

for tool in go docker kind kubectl helm openssl curl tcpdump; do
  command -v "$tool" >/dev/null || { printf 'missing required tool: %s\n' "$tool" >&2; exit 1; }
done
if [[ $PERFORMANCE == 1 ]]; then
  command -v node >/dev/null || { printf 'missing required tool for UI evidence: node\n' >&2; exit 1; }
  PLAYWRIGHT_MODULE="$ROOT/web/node_modules/playwright/index.mjs" node --input-type=module -e 'const { chromium } = await import(process.env.PLAYWRIGHT_MODULE); const browser = await chromium.launch({headless: true}); await browser.close();' || { printf 'Playwright Chromium is required: run npm --prefix web ci && npx --prefix web playwright install chromium\n' >&2; exit 1; }
fi
docker info >/dev/null

collect_diagnostics() {
  local kubeconfig=$ARTIFACTS/kubeconfig
  [[ -s $kubeconfig ]] || return 0
  printf 'Collecting cluster evidence in %s\n' "$ARTIFACTS"
  kubectl --kubeconfig="$kubeconfig" get nodes,pods,svc,ingress,capturepolicies,capturesessions -A -o wide >"$ARTIFACTS/resources.txt" 2>&1 || true
  kubectl --kubeconfig="$kubeconfig" get events -A --sort-by=.lastTimestamp >"$ARTIFACTS/events.txt" 2>&1 || true
  kubectl --kubeconfig="$kubeconfig" get capturepolicies,capturesessions -A -o yaml >"$ARTIFACTS/capture-resources.yaml" 2>&1 || true
  local namespace pod container
  for namespace in kubecap shop ingress-nginx; do
    mkdir -p "$ARTIFACTS/logs/$namespace"
    while read -r pod; do
      [[ -n $pod ]] || continue
      for container in $(kubectl --kubeconfig="$kubeconfig" -n "$namespace" get pod "$pod" -o jsonpath='{.spec.containers[*].name}' 2>/dev/null); do
        kubectl --kubeconfig="$kubeconfig" -n "$namespace" logs "$pod" -c "$container" --all-containers=false >"$ARTIFACTS/logs/$namespace/$pod-$container.log" 2>&1 || true
        kubectl --kubeconfig="$kubeconfig" -n "$namespace" logs "$pod" -c "$container" --previous >"$ARTIFACTS/logs/$namespace/$pod-$container.previous.log" 2>&1 || true
      done
    done < <(kubectl --kubeconfig="$kubeconfig" -n "$namespace" get pods -o name 2>/dev/null | sed 's#^pod/##')
  done
}

finish() {
  local status=$?
  trap - EXIT
  collect_diagnostics || true
  local disposition=FAIL
  if [[ $status -eq 0 ]]; then
    disposition=$(performance_disposition)
  fi
  if [[ $status -eq 0 && $KEEP != 1 ]]; then
    kind delete cluster --name "$CLUSTER_NAME"
    printf '%s: e2e evidence: %s\n' "$disposition" "$ARTIFACTS"
  elif [[ $status -eq 0 ]]; then
    printf '%s: cluster and evidence preserved: %s\n' "$disposition" "$ARTIFACTS"
  else
    printf 'FAIL: cluster %s and namespaces preserved; logs: %s\n' "$CLUSTER_NAME" "$ARTIFACTS" >&2
  fi
  exit "$status"
}
trap finish EXIT

if kind get clusters | grep -Fxq "$CLUSTER_NAME"; then
  printf 'Kind cluster %s already exists; remove it with bash tests/e2e/run.sh --cleanup\n' "$CLUSTER_NAME" >&2
  exit 1
fi
if [[ $PERFORMANCE == 1 ]]; then
  rm -f "$ARTIFACTS/performance-acceptance.json" "$ARTIFACTS/performance-overload.json" "$ARTIFACTS/performance-smoke.json"
fi

if [[ $SKIP_BUILD != 1 ]]; then
  docker build --platform "linux/$(go env GOARCH)" --build-arg GOPROXY=${GOPROXY:-https://proxy.golang.org,direct} --build-arg KUBECAP_VERSION="$RELEASE_VERSION" -f "$ROOT/build/Dockerfile.server" -t kubecap-server:test "$ROOT"
  docker build --platform "linux/$(go env GOARCH)" --build-arg GOPROXY=${GOPROXY:-https://proxy.golang.org,direct} --build-arg KUBECAP_VERSION="$RELEASE_VERSION" -f "$ROOT/build/Dockerfile.agent" -t kubecap-agent:test "$ROOT"
fi

WORKLOAD_SRC=$(mktemp -d "${TMPDIR:-/tmp}/kubecap-workload.XXXXXX")
trap 'rm -rf "$WORKLOAD_SRC"' RETURN
cat >"$WORKLOAD_SRC/main.go" <<'GO'
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var sent atomic.Uint64
var failed atomic.Uint64

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" { return value }
	return fallback
}

func number(key string, fallback int) int {
	value, err := strconv.Atoi(env(key, strconv.Itoa(fallback)))
	if err != nil || value < 1 { log.Fatalf("invalid %s", key) }
	return value
}

func serve() {
	httpPort := env("HTTP_PORT", "8080")
	tcpPort := env("TCP_PORT", "9090")
	udpPort := env("UDP_PORT", "9091")
	go func() {
		listener, err := net.Listen("tcp", ":"+tcpPort)
		if err != nil { log.Fatal(err) }
		for {
			conn, err := listener.Accept()
			if err != nil { log.Fatal(err) }
			go func(conn net.Conn) { defer conn.Close(); _, _ = io.Copy(conn, conn) }(conn)
		}
	}()
	go func() {
		conn, err := net.ListenPacket("udp", ":"+udpPort)
		if err != nil { log.Fatal(err) }
		buffer := make([]byte, 65535)
		for {
			n, address, err := conn.ReadFrom(buffer)
			if err != nil { log.Fatal(err) }
			_, _ = conn.WriteTo(buffer[:n], address)
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ready\n") })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-KubeCAP-E2E", r.URL.Path)
		_, _ = w.Write(bytes.Repeat([]byte("kubecap-e2e-http-response-"), 43))
	})
	log.Printf("serving HTTP/:%s TCP/:%s UDP/:%s", httpPort, tcpPort, udpPort)
	log.Fatal(http.ListenAndServe(":"+httpPort, mux))
}

func pace() *time.Ticker { return time.NewTicker(time.Second / time.Duration(number("RATE", 20))) }
func operation(err error) { if err != nil { failed.Add(1) } else { sent.Add(1) } }

func generateHTTP(payload []byte) {
	ticker := pace(); defer ticker.Stop()
	client := &http.Client{Timeout: 3 * time.Second}
	for range ticker.C {
		response, err := client.Post("http://"+env("HTTP_TARGET", "web.shop.svc:8080")+"/orders", "application/octet-stream", bytes.NewReader(payload))
		if err == nil { _, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 2048)); err = response.Body.Close() }
		operation(err)
	}
}

func generateTCP(payload []byte) {
	ticker := pace(); defer ticker.Stop()
	for range ticker.C {
		conn, err := net.DialTimeout("tcp", env("TCP_TARGET", "db-0.db.shop.svc:9090"), 3*time.Second)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(3*time.Second))
			_, err = conn.Write(payload)
			if err == nil { _, err = io.ReadFull(conn, make([]byte, len(payload))) }
			_ = conn.Close()
		}
		operation(err)
	}
}

func generateUDP(payload []byte, rate int) {
	ticker := time.NewTicker(time.Second / time.Duration(rate)); defer ticker.Stop()
	oneWay := env("UDP_ONE_WAY", "0") == "1"
	var persistent net.Conn
	defer func() { if persistent != nil { _ = persistent.Close() } }()
	for range ticker.C {
		if oneWay && persistent != nil {
			_, err := persistent.Write(payload)
			operation(err)
			if err != nil { _ = persistent.Close(); persistent = nil }
			continue
		}
		conn, err := net.DialTimeout("udp", env("UDP_TARGET", "web.shop.svc:9091"), 3*time.Second)
		if err == nil {
			if oneWay {
				persistent = conn
				_, err = persistent.Write(payload)
			} else {
				_ = conn.SetDeadline(time.Now().Add(3*time.Second))
				_, err = conn.Write(payload)
				if err == nil { _, err = conn.Read(make([]byte, 65535)) }
				_ = conn.Close()
			}
		}
		operation(err)
	}
}

func dnsQuery(name string) []byte {
	query := []byte{0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	return append(query, 0, 0, 1, 0, 1)
}

func generateDNS() {
	ticker := pace(); defer ticker.Stop()
	query := dnsQuery(env("DNS_NAME", "web.shop.svc"))
	for range ticker.C {
		conn, err := net.DialTimeout("udp", env("DNS_TARGET", "kube-dns.kube-system.svc:53"), 3*time.Second)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(3*time.Second))
			binary.BigEndian.PutUint16(query, uint16(time.Now().UnixNano()))
			_, err = conn.Write(query)
			if err == nil { _, err = conn.Read(make([]byte, 4096)) }
			_ = conn.Close()
		}
		operation(err)
	}
}

func generate() {
	payload := bytes.Repeat([]byte("P"), number("PACKET_SIZE", 1024))
	if env("UDP_ONLY", "0") == "1" {
		workers := number("WORKERS", 1)
		rate := number("RATE", 20) / workers
		if rate < 1 { rate = 1 }
		for range workers { go generateUDP(payload, rate) }
	} else {
		go generateHTTP(payload)
		go generateTCP(payload)
		go generateUDP(payload, number("RATE", 20))
		go generateDNS()
	}
	duration := env("DURATION", "")
	var done <-chan time.Time
	if duration != "" {
		parsed, err := time.ParseDuration(duration)
		if err != nil { log.Fatal(err) }
		done = time.After(parsed)
	}
	ticker := time.NewTicker(10 * time.Second); defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			fmt.Printf("traffic_sent=%d traffic_failed=%d\n", sent.Load(), failed.Load())
		case <-done:
			fmt.Printf("traffic_complete sent=%d failed=%d\n", sent.Load(), failed.Load())
			if failed.Load() != 0 { os.Exit(1) }
			return
		}
	}
}

type latencyExample struct {
	SessionID string `json:"sessionID"`
	CaptureTimestamp time.Time `json:"captureTimestamp"`
	ReceiptTimestamp time.Time `json:"receiptTimestamp"`
	LatencyNs int64 `json:"latencyNs"`
}

type livePacket struct {
	Timestamp time.Time `json:"timestamp"`
	Length uint32 `json:"length"`
}

type liveSessionResult struct {
	Samples int `json:"samples"`
	Gaps uint64 `json:"gapEvents"`
	FutureDated uint64 `json:"futureDated"`
	MinNs int64 `json:"minNs"`
	MaxNs int64 `json:"maxNs"`
	FirstSample time.Time `json:"firstSample"`
	LastSample time.Time `json:"lastSample"`
}

type liveResult struct {
	ClockDomain string `json:"clockDomain"`
	Sessions int `json:"sessions"`
	Samples int `json:"samples"`
	Gaps uint64 `json:"gapEvents"`
	FutureDated uint64 `json:"futureDated"`
	MinNs int64 `json:"minNs"`
	P95Ns int64 `json:"p95Ns"`
	MaxNs int64 `json:"maxNs"`
	MeanPacketBytes float64 `json:"meanPacketBytes"`
	ReadErrors uint64 `json:"readErrors"`
	CollectionStart time.Time `json:"collectionStart"`
	CollectionEnd time.Time `json:"collectionEnd"`
	CollectionDurationNs int64 `json:"collectionDurationNs"`
	PerSession map[string]liveSessionResult `json:"perSession"`
	FutureDatedExamples []latencyExample `json:"futureDatedExamples,omitempty"`
}

type liveCollector struct {
	mu sync.Mutex
	latencies []time.Duration
	totalBytes uint64
	futureDated uint64
	gaps uint64
	readErrors uint64
	minimum time.Duration
	maximum time.Duration
	start time.Time
	end time.Time
	duration time.Duration
	started chan struct{}
	perSession map[string]*liveSessionResult
	examples []latencyExample
}

func newLiveCollector(sessions []string, duration time.Duration) *liveCollector {
	collector := &liveCollector{duration: duration, started: make(chan struct{}), perSession: map[string]*liveSessionResult{}}
	for _, session := range sessions { collector.perSession[session] = &liveSessionResult{} }
	return collector
}

func durationSetting(key, fallback string) time.Duration {
	value, err := time.ParseDuration(env(key, fallback))
	if err != nil || value < 0 { log.Fatalf("invalid %s", key) }
	return value
}

func (c *liveCollector) startCollection() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.start.IsZero() { return false }
	c.start = time.Now()
	c.end = c.start.Add(c.duration)
	close(c.started)
	return true
}

func (c *liveCollector) add(session string, captureTime, received time.Time, length uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.start.IsZero() || received.Before(c.start) || received.After(c.end) { return }
	latency := received.Sub(captureTime)
	coverage := c.perSession[session]
	if coverage == nil { return }
	if coverage.Samples == 0 || latency.Nanoseconds() < coverage.MinNs { coverage.MinNs = latency.Nanoseconds() }
	if coverage.Samples == 0 || latency.Nanoseconds() > coverage.MaxNs { coverage.MaxNs = latency.Nanoseconds() }
	if coverage.Samples == 0 { coverage.FirstSample = received }
	coverage.LastSample = received
	coverage.Samples++
	if len(c.latencies) == 0 || latency < c.minimum { c.minimum = latency }
	if len(c.latencies) == 0 || latency > c.maximum { c.maximum = latency }
	if latency < 0 {
		c.futureDated++
		coverage.FutureDated++
		if len(c.examples) < 5 { c.examples = append(c.examples, latencyExample{SessionID: session, CaptureTimestamp: captureTime, ReceiptTimestamp: received, LatencyNs: latency.Nanoseconds()}) }
	}
	c.latencies = append(c.latencies, latency)
	c.totalBytes += uint64(length)
}

func (c *liveCollector) recordGap(session string, received time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.start.IsZero() || received.Before(c.start) || received.After(c.end) { return }
	c.gaps++
	if coverage := c.perSession[session]; coverage != nil { coverage.Gaps++ }
}

func (c *liveCollector) readError() {
	c.mu.Lock()
	c.readErrors++
	c.mu.Unlock()
}

func (c *liveCollector) result(sessions int, collectionEnd time.Time) liveResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	perSession := map[string]liveSessionResult{}
	for session, coverage := range c.perSession { perSession[session] = *coverage }
	result := liveResult{ClockDomain: "kind-linux-vm", Sessions: sessions, Samples: len(c.latencies), Gaps: c.gaps, FutureDated: c.futureDated, ReadErrors: c.readErrors, MinNs: c.minimum.Nanoseconds(), MaxNs: c.maximum.Nanoseconds(), CollectionStart: c.start, CollectionEnd: collectionEnd, CollectionDurationNs: collectionEnd.Sub(c.start).Nanoseconds(), PerSession: perSession, FutureDatedExamples: append([]latencyExample(nil), c.examples...)}
	if len(c.latencies) != 0 {
		sort.Slice(c.latencies, func(i, j int) bool { return c.latencies[i] < c.latencies[j] })
		result.P95Ns = c.latencies[int(float64(len(c.latencies)-1)*0.95)].Nanoseconds()
		result.MeanPacketBytes = float64(c.totalBytes) / float64(len(c.latencies))
	}
	return result
}

func liveLogin(server string) string {
	body, _ := json.Marshal(map[string]string{"token": env("KUBECAP_TOKEN", "")})
	request, err := http.NewRequest(http.MethodPost, server+"/api/v1/auth/token", bytes.NewReader(body))
	if err != nil { log.Fatal(err) }
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", server)
	response, err := (&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil { log.Fatal(err) }
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		log.Fatalf("live Token login returned %d: %s", response.StatusCode, message)
	}
	var cookies []string
	for _, cookie := range response.Cookies() {
		if cookie.Name == "kubecap_session" || cookie.Name == "kubecap_csrf" { cookies = append(cookies, cookie.Name+"="+cookie.Value) }
	}
	if len(cookies) != 2 { log.Fatal("live Token login did not return both cookies") }
	return strings.Join(cookies, "; ")
}

// live subscribes before exposing readiness and starts only on an explicit HTTP
// control request. Every raw latency is retained without clamping, filtering,
// host timestamps, or offset subtraction.
func live() {
	server := strings.TrimRight(env("LIVE_SERVER", "http://kubecap-server.kubecap.svc:8080"), "/")
	namespace := env("LIVE_NAMESPACE", "shop")
	sessionValues := strings.Split(env("LIVE_SESSIONS", ""), ",")
	if len(sessionValues) == 0 || sessionValues[0] == "" { log.Fatal("LIVE_SESSIONS is required") }
	duration := durationSetting("LIVE_DURATION", "30m")
	if duration <= 0 { log.Fatal("LIVE_DURATION must be positive") }
	cookie := liveLogin(server)
	scheme := "ws"
	if strings.HasPrefix(server, "https://") { scheme = "wss" }
	dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second}
	var connections []*websocket.Conn
	for _, session := range sessionValues {
		endpoint := fmt.Sprintf("%s://%s/api/v1/live?namespace=%s&session=%s", scheme, strings.TrimPrefix(strings.TrimPrefix(server, "http://"), "https://"), url.QueryEscape(namespace), url.QueryEscape(session))
		header := http.Header{}
		header.Set("Origin", server)
		header.Set("Cookie", cookie)
		connection, response, err := dialer.Dial(endpoint, header)
		if err != nil {
			for _, open := range connections { _ = open.Close() }
			if response != nil { _ = response.Body.Close() }
			log.Fatalf("live WebSocket %s: %v", session, err)
		}
		connections = append(connections, connection)
	}
	collector := newLiveCollector(sessionValues, duration)
	var wait sync.WaitGroup
	for index, connection := range connections {
		wait.Add(1)
		go func(session string, connection *websocket.Conn) {
			defer wait.Done()
			for {
				var event struct {
					Type string `json:"type"`
					Packet *livePacket `json:"packet"`
					Packets []livePacket `json:"packets"`
				}
				if err := connection.ReadJSON(&event); err != nil {
					collector.mu.Lock()
					active := !collector.start.IsZero() && time.Now().Before(collector.end)
					collector.mu.Unlock()
					if active { collector.readError() }
					return
				}
				received := time.Now()
				if event.Type == "gap" {
					collector.recordGap(session, received)
					continue
				}
				if event.Type == "packet" && event.Packet != nil {
					collector.add(session, event.Packet.Timestamp, received, event.Packet.Length)
					continue
				}
				if event.Type == "batch" {
					for index := range event.Packets {
						packet := &event.Packets[index]
						collector.add(session, packet.Timestamp, received, packet.Length)
					}
				}
			}
		}(sessionValues[index], connection)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "all subscriptions ready\n") })
	mux.HandleFunc("POST /start", func(w http.ResponseWriter, _ *http.Request) {
		if !collector.startCollection() { http.Error(w, "collection already started", http.StatusConflict); return }
		_ = json.NewEncoder(w).Encode(map[string]string{"start": collector.start.Format(time.RFC3339Nano), "end": collector.end.Format(time.RFC3339Nano)})
	})
	control := &http.Server{Addr: env("LIVE_CONTROL", ":18080"), Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { if err := control.ListenAndServe(); err != nil { log.Fatal(err) } }()
	<-collector.started
	time.Sleep(duration)
	collectionEnd := time.Now()
	for _, connection := range connections { _ = connection.Close() }
	wait.Wait()
	_ = json.NewEncoder(os.Stdout).Encode(collector.result(len(connections), collectionEnd))
}

func metricsProxy() {
	target := strings.TrimRight(env("METRICS_TARGET", ""), "/")
	if target == "" { log.Fatal("METRICS_TARGET is required") }
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "metrics relay ready\n") })
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		response, err := client.Get(target + "/metrics")
		if err != nil { http.Error(w, err.Error(), http.StatusBadGateway); return }
		defer response.Body.Close()
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	})
	log.Fatal(http.ListenAndServe(env("METRICS_CONTROL", ":18080"), mux))
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if len(os.Args) != 2 { log.Fatal("usage: workload serve|generate|live|metrics-proxy") }
	switch os.Args[1] {
	case "serve": serve()
	case "generate": generate()
	case "live": live()
	case "metrics-proxy": metricsProxy()
	default: log.Fatal("usage: workload serve|generate|live|metrics-proxy")
	}
}
GO
cat >"$WORKLOAD_SRC/Dockerfile" <<'DOCKERFILE'
FROM scratch
COPY workload /workload
ENTRYPOINT ["/workload"]
DOCKERFILE
CGO_ENABLED=0 GOOS=linux GOARCH="$(go env GOARCH)" go -C "$ROOT" build -trimpath -ldflags='-s -w' -o "$WORKLOAD_SRC/workload" "$WORKLOAD_SRC/main.go"
docker build --platform "linux/$(go env GOARCH)" -t kubecap-e2e-workload:test "$WORKLOAD_SRC"
mkdir -p "$WORKLOAD_SRC/invalid-bpf"
printf 'invalid eBPF object for fallback testing\n' >"$WORKLOAD_SRC/invalid-bpf/bpf_amd64.o"
printf 'invalid eBPF object for fallback testing\n' >"$WORKLOAD_SRC/invalid-bpf/bpf_arm64.o"
cat >"$WORKLOAD_SRC/invalid-bpf/overlay.json" <<EOF
{"Replace":{"$ROOT/internal/agent/ebpf/bpf_amd64.o":"$WORKLOAD_SRC/invalid-bpf/bpf_amd64.o","$ROOT/internal/agent/ebpf/bpf_arm64.o":"$WORKLOAD_SRC/invalid-bpf/bpf_arm64.o"}}
EOF
CGO_ENABLED=0 GOOS=linux GOARCH="$(go env GOARCH)" go -C "$ROOT" build -overlay="$WORKLOAD_SRC/invalid-bpf/overlay.json" \
  -ldflags="-X github.com/kubenetworks/kubecap/internal/buildinfo.Version=${RELEASE_VERSION}" \
  -o "$WORKLOAD_SRC/invalid-bpf/kubecap-agent" ./cmd/kubecap-agent
cat >"$WORKLOAD_SRC/invalid-bpf/Dockerfile" <<'DOCKERFILE'
FROM kubecap-agent:test
COPY kubecap-agent /usr/local/bin/kubecap-agent
DOCKERFILE
docker build --platform "linux/$(go env GOARCH)" -t kubecap-e2e-agent-invalid-bpf:test "$WORKLOAD_SRC/invalid-bpf"

curl --fail --location --retry 3 --retry-all-errors --connect-timeout 15 --max-time 60 \
  --output "$ARTIFACTS/ingress-nginx-pinned.yaml" "$INGRESS_MANIFEST"
# The archive imports the selected platform manifest, not the remote multi-arch
# index digest. Keep the pinned original and deploy the equivalent loaded tag.
sed -E 's#^( *image: *[^ ]+)@sha256:[0-9a-f]{64}#\1#' "$ARTIFACTS/ingress-nginx-pinned.yaml" >"$ARTIFACTS/ingress-nginx.yaml"
if [[ ${KUBECAP_E2E_SKIP_PULL:-0} != 1 ]]; then
  for image in "$INGRESS_CONTROLLER_IMAGE" "$INGRESS_CERTGEN_IMAGE" "$CLICKHOUSE_IMAGE"; do
    docker pull --platform "linux/$(go env GOARCH)" "$image"
  done
fi
docker image inspect kubecap-server:test kubecap-agent:test kubecap-e2e-workload:test kubecap-e2e-agent-invalid-bpf:test \
  "$INGRESS_CONTROLLER_IMAGE" "$INGRESS_CERTGEN_IMAGE" "$CLICKHOUSE_IMAGE" >"$ARTIFACTS/image-inspect.json"
SERVER_USER=$(docker image inspect kubecap-server:test --format '{{.Config.User}}')
if [[ ! $SERVER_USER =~ ^[1-9][0-9]*:[1-9][0-9]*$ ]]; then
  printf 'kubecap-server must use a numeric nonroot UID/GID for runAsNonRoot; got %q\n' "$SERVER_USER" >&2
  exit 1
fi

if [[ ${KUBECAP_E2E_KIND_PROXY:-0} == 1 ]]; then
  kind create cluster --name "$CLUSTER_NAME" --config "$ROOT/tests/e2e/kind-config.yaml" --wait 120s
else
  # A host loopback proxy is unreachable from Kind's node containers.
  env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
    kind create cluster --name "$CLUSTER_NAME" --config "$ROOT/tests/e2e/kind-config.yaml" --wait 120s
fi
# Kubernetes Localhost profiles must be installed by an administrator on each
# node. Kind's disposable nodes receive the same reviewed chart file directly.
kind get nodes --name "$CLUSTER_NAME" | while read -r node; do
  docker exec -i "$node" sh -c 'mkdir -p /var/lib/kubelet/seccomp/kubecap && cat > /var/lib/kubelet/seccomp/kubecap/kubecap-agent.json' < "$ROOT/charts/kubecap/files/kubecap-agent-seccomp.json"
  docker exec "$node" test -s /var/lib/kubelet/seccomp/kubecap/kubecap-agent.json
done
kind get kubeconfig --name "$CLUSTER_NAME" >"$ARTIFACTS/kubeconfig"
chmod 600 "$ARTIFACTS/kubeconfig"
export KUBECONFIG=$ARTIFACTS/kubeconfig
export KUBECAP_E2E_KUBECONFIG=$KUBECONFIG
export KUBECAP_E2E_BASE_URL=https://localhost:18443
export KUBECAP_E2E_INGRESS_URL=https://localhost:18443
export KUBECAP_E2E_ARTIFACTS=$ARTIFACTS

IMAGE_ARCHIVE=$WORKLOAD_SRC/images.tar
docker save --platform "linux/$(go env GOARCH)" -o "$IMAGE_ARCHIVE" \
  kubecap-server:test kubecap-agent:test kubecap-e2e-workload:test kubecap-e2e-agent-invalid-bpf:test \
  "$INGRESS_CONTROLLER_IMAGE" "$INGRESS_CERTGEN_IMAGE" "$CLICKHOUSE_IMAGE"
kind load image-archive "$IMAGE_ARCHIVE" --name "$CLUSTER_NAME"
rm -f "$IMAGE_ARCHIVE"
kubectl apply -f "$ROOT/tests/e2e/workloads.yaml"
kubectl apply -f "$ROOT/tests/e2e/rbac.yaml"
kubectl -n shop rollout status deployment/web --timeout=180s
kubectl -n shop rollout status statefulset/db --timeout=180s
kubectl -n shop rollout status deployment/hostnet --timeout=180s

kubectl apply -f "$ARTIFACTS/ingress-nginx.yaml"
kubectl -n ingress-nginx rollout status deployment/ingress-nginx-controller --timeout=240s

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,DNS:localhost,IP:127.0.0.1' \
  -keyout "$ARTIFACTS/ingress-key.pem" -out "$ARTIFACTS/ingress-cert.pem" >/dev/null 2>&1
kubectl create namespace kubecap
kubectl -n kubecap create secret tls kubecap-ingress-tls --cert="$ARTIFACTS/ingress-cert.pem" --key="$ARTIFACTS/ingress-key.pem"
CGO_ENABLED=0 go -C "$ROOT" build -o "$ARTIFACTS/kubecap" ./cmd/kubecap
CGO_ENABLED=0 go -C "$ROOT" build -o "$ARTIFACTS/kubectl-cap" ./cmd/kubectl-cap
export KUBECAP_E2E_CLI=$ARTIFACTS/kubecap
export KUBECAP_E2E_KUBECTL_CLI=$ARTIFACTS/kubectl-cap

INSTALL_VALUES=(
  --set server.image.repository=kubecap-server --set server.image.tag=test --set server.image.pullPolicy=Never
  --set agent.image.repository=kubecap-agent --set agent.image.tag=test --set agent.image.pullPolicy=Never
  --set server.resources.limits.memory=2Gi --set agent.resources.limits.memory=512Mi
  --set server.loginPerPeerPerMinute=10000 --set server.loginGlobalPerMinute=100000
  --set clickhouse.embedded.enabled=true --set clickhouse.embedded.storage=2Gi --set clickhouse.embedded.image="$CLICKHOUSE_IMAGE"
  --set "networkPolicy.allowCIDRs[0]=172.18.0.0/16"
  --set ingress.enabled=true --set ingress.className=nginx --set ingress.host=localhost
)
case ${KUBECAP_E2E_INSTALLER:-helm} in
  helm)
    helm upgrade --install kubecap "$ROOT/charts/kubecap" --namespace kubecap "${INSTALL_VALUES[@]}"
    ;;
  cli)
    "$ARTIFACTS/kubecap" --kubeconfig "$KUBECONFIG" --namespace kubecap install "${INSTALL_VALUES[@]}"
    ;;
  *)
    printf 'KUBECAP_E2E_INSTALLER must be helm or cli\n' >&2
    exit 2
    ;;
esac
# Kind maps HTTPS to a nonstandard host port; Origin validation must include it.
kubectl -n kubecap set env deployment/kubecap-server ALLOWED_ORIGINS=https://localhost:18443
kubectl -n kubecap rollout status statefulset/kubecap-clickhouse --timeout=300s
kubectl -n kubecap rollout status deployment/kubecap-server --timeout=300s
kubectl -n kubecap rollout status daemonset/kubecap-agent --timeout=300s
kubectl -n shop rollout status deployment/traffic --timeout=180s

if [[ $PERFORMANCE == 1 ]]; then
  go -C "$ROOT" test -tags=e2e ./tests/e2e -run 'TestPerformanceAcceptance|TestPerformanceOverload' -count=1 -v -timeout 75m | tee "$ARTIFACTS/performance.txt"
else
  go -C "$ROOT" test -tags=e2e ./tests/e2e -skip 'TestPerformance' -count=1 -v -timeout 25m | tee "$ARTIFACTS/e2e.txt"
fi
