//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	corev1 "k8s.io/api/core/v1"
)

const (
	performanceServerRSSLimit = uint64(2 << 30)
	performanceQueueCapacity  = 10000
)

func TestLiveLatencyClockDomainProbe(t *testing.T) {
	env := requireCluster(t)
	sessions := env.StartPerformanceTraffic(t, "clock-domain-probe", 2, 100, false)
	recorder, err := env.StartLiveRecorder(t, sessions, 0, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	time.Sleep(60 * time.Second)
	statistics := recorder.Statistics(t)
	data, err := json.MarshalIndent(statistics, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.artifacts, "clock-domain-probe.json"), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("in-VM probe domain=%s samples=%d negative=%d p95=%s min=%s max=%s meanBytes=%.1f readErrors=%d", statistics.ClockDomain, statistics.Samples, statistics.Negative, time.Duration(statistics.P95Ns), time.Duration(statistics.MinNs), time.Duration(statistics.MaxNs), statistics.MeanPacketBytes, statistics.ReadErrors)
	count := statistics.Samples
	negative := statistics.Negative
	if statistics.ClockDomain != "kind-linux-vm" {
		t.Fatalf("live recorder clock domain=%q, want kind-linux-vm", statistics.ClockDomain)
	}
	if statistics.ReadErrors != 0 {
		t.Fatalf("live recorder WebSocket read errors=%d", statistics.ReadErrors)
	}
	if count == 0 {
		t.Fatal("clock-domain probe received no live packets")
	}
	if negative != 0 {
		t.Fatalf("mixed capture/receipt clock domains produced %d negative samples out of %d", negative, count)
	}
}

func TestPerformanceAcceptance(t *testing.T) {
	env := requirePerformanceCluster(t)
	duration := durationEnvironment(t, "KUBECAP_E2E_PERF_DURATION", 30*time.Minute)
	warmup := durationEnvironment(t, "KUBECAP_E2E_PERF_WARMUP", 2*time.Minute)
	pps := intEnvironment(t, "KUBECAP_E2E_PERF_PPS", 5000)
	acceptanceEligible := duration == 30*time.Minute && warmup >= 2*time.Minute && pps == 5000
	sessions := env.StartPerformanceTraffic(t, "performance-acceptance", 10, pps/2, false)
	recorder, err := env.StartLiveRecorder(t, sessions, warmup, duration)
	if len(sessions) != 10 {
		t.Fatalf("Session count=%d, want 10", len(sessions))
	}
	client := env.Login(t, "viewpayload", env.baseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	t.Logf("performance warmup=%s measurement=%s targetCapturedPPS=%d", warmup, duration, pps)
	time.Sleep(warmup)
	startCounters := env.PolicyCounters(t, "shop", "performance-acceptance")
	start := time.Now()
	memory := env.SampleServerRSS(t, duration, minDuration(30*time.Second, maxDuration(time.Second, duration/20)))
	elapsed := time.Since(start)
	endCounters := env.PolicyCounters(t, "shop", "performance-acceptance")
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=0")
	statistics := recorder.Statistics(t)
	meanBytes := statistics.MeanPacketBytes
	livePackets := statistics.Samples
	negativeLatency := statistics.Negative
	p95 := time.Duration(statistics.P95Ns)
	maxRSS, monotonic := memoryStatistics(memory)
	report := env.PerformanceReport(t, "performance-acceptance", acceptanceEligible, pps, elapsed, memory)
	report.Warmup = warmup.String()
	report.LivePackets = livePackets
	report.LiveP95Latency = p95.String()
	report.MeanPacketBytes = meanBytes
	report.NegativeLatencySamples = negativeLatency
	report.LiveClockDomain = statistics.ClockDomain
	report.LiveMinLatency = time.Duration(statistics.MinNs).String()
	report.LiveMaxLatency = time.Duration(statistics.MaxNs).String()
	report.LiveReadErrors = statistics.ReadErrors
	report.MaxServerRSSBytes = maxRSS
	report.PostWarmupMonotonicGrowth = monotonic
	report.StartCounters = startCounters
	report.EndCounters = endCounters
	report.TotalReportedDrops = counterDropDelta(startCounters, endCounters)
	report.APIDropsMatch = env.APIDropsEqual(t, client, "performance-acceptance", endCounters)
	report.ObservedCapturedPPS = counterRate(startCounters, endCounters, elapsed)

	if report.TotalReportedDrops == 0 {
		report.InternalQueueDropsKnown = true
		report.InternalQueueDrops = 0
	} else {
		report.Errors = append(report.Errors, fmt.Sprintf("aggregate internal/kernel/reader drops=%d, want 0; per-component drops are not exposed", report.TotalReportedDrops))
	}
	if livePackets == 0 {
		report.Errors = append(report.Errors, "no live packets were measured")
	}
	if p95 > 2*time.Second {
		report.Errors = append(report.Errors, fmt.Sprintf("live p95=%s, limit=2s", p95))
	}
	if negativeLatency != 0 {
		report.Errors = append(report.Errors, fmt.Sprintf("negative capture-to-live latency samples=%d", negativeLatency))
	}
	if statistics.ClockDomain != "kind-linux-vm" || statistics.ReadErrors != 0 {
		report.Errors = append(report.Errors, fmt.Sprintf("live recorder domain=%q readErrors=%d", statistics.ClockDomain, statistics.ReadErrors))
	}
	if maxRSS == 0 || maxRSS > performanceServerRSSLimit {
		report.Errors = append(report.Errors, fmt.Sprintf("Server maximum RSS=%d bytes, limit=%d", maxRSS, performanceServerRSSLimit))
	}
	if monotonic {
		report.Errors = append(report.Errors, "Server RSS increased at every post-warmup sample")
	}
	if !report.APIDropsMatch {
		report.Errors = append(report.Errors, "Session/API drop counters differ")
	}
	if report.ObservedCapturedPPS < float64(pps)*0.8 || report.ObservedCapturedPPS > float64(pps)*1.2 {
		report.Errors = append(report.Errors, fmt.Sprintf("captured pps=%.1f, target=%d (+/-20%%)", report.ObservedCapturedPPS, pps))
	}
	if meanBytes < 900 || meanBytes > 1200 {
		report.Errors = append(report.Errors, fmt.Sprintf("mean packet size=%.1f bytes, target approximately 1KiB", meanBytes))
	}
	report.AcceptancePass = acceptanceEligible && len(report.Errors) == 0
	writePerformanceReport(t, env, "performance-acceptance.json", report)
	for _, failure := range report.Errors {
		t.Error(failure)
	}
	if !acceptanceEligible {
		t.Log("SMOKE MEASUREMENT ONLY: duration, warmup, or pps override makes this ineligible for performance acceptance")
	}
}

func TestPerformanceOverload(t *testing.T) {
	env := requirePerformanceCluster(t)
	t.Cleanup(func() {
		_, _ = env.kubectl(context.Background(), nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=1")
	})
	duration := durationEnvironment(t, "KUBECAP_E2E_PERF_OVERLOAD_DURATION", 90*time.Second)
	pps := intEnvironment(t, "KUBECAP_E2E_PERF_OVERLOAD_PPS", 50000)
	sessions := env.StartPerformanceTraffic(t, "performance-overload", 2, pps, true)
	if len(sessions) != 2 {
		t.Fatalf("overload Session count=%d, want 2", len(sessions))
	}
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	start := time.Now()
	outageAt := start.Add(duration / 4)
	restoreAt := start.Add(duration / 2)
	var memory []memorySample
	var maxGeneration uint64
	interval := minDuration(10*time.Second, maxDuration(time.Second, duration/12))
	for time.Since(start) < duration {
		now := time.Now()
		if !now.Before(outageAt) && now.Before(restoreAt) {
			env.Kubectl(t, nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=0")
			outageAt = time.Now().Add(100 * 365 * 24 * time.Hour)
		}
		if !now.Before(restoreAt) {
			env.Kubectl(t, nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=1")
			restoreAt = time.Now().Add(100 * 365 * 24 * time.Hour)
		}
		memory = append(memory, memorySample{Elapsed: time.Since(start).String(), RSSBytes: env.ServerRSSBytes(t)})
		if generation := totalGeneration(env.PolicyCounters(t, "shop", "performance-overload")); generation > maxGeneration {
			maxGeneration = generation
		}
		time.Sleep(interval)
	}
	env.Kubectl(t, nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=1")
	env.Kubectl(t, nil, "-n", "kubecap", "rollout", "status", "statefulset/kubecap-clickhouse", "--timeout=300s")
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=0")
	endCounters := env.PolicyCounters(t, "shop", "performance-overload")
	client := env.Login(t, "viewpayload", env.baseURL)
	apiMatch := env.WaitPerformanceCountersMatch(t, client, "performance-overload")
	stableGeneration := totalGeneration(env.PolicyCounters(t, "shop", "performance-overload"))
	time.Sleep(15 * time.Second)
	retriesAfterRecovery := totalGeneration(env.PolicyCounters(t, "shop", "performance-overload")) - stableGeneration
	maxRSS, monotonic := memoryStatistics(memory)
	report := env.PerformanceReport(t, "performance-overload", false, pps, time.Since(start), memory)
	report.EndCounters = endCounters
	report.TotalReportedDrops = totalDrops(endCounters)
	report.APIDropsMatch = apiMatch
	report.MaxServerRSSBytes = maxRSS
	report.PostWarmupMonotonicGrowth = monotonic
	report.MaxObservedGeneration = maxGeneration
	report.GenerationChangesAfterRecovery = retriesAfterRecovery
	report.QueueCapacityPerSession = performanceQueueCapacity
	if report.TotalReportedDrops == 0 {
		report.Errors = append(report.Errors, "overload did not produce any measured drops")
	}
	if !apiMatch {
		report.Errors = append(report.Errors, "overload Session/API drops differ")
	}
	if maxRSS == 0 || maxRSS > performanceServerRSSLimit || monotonic {
		report.Errors = append(report.Errors, fmt.Sprintf("bounded queue evidence failed: maxRSS=%d monotonic=%t", maxRSS, monotonic))
	}
	if retriesAfterRecovery != 0 {
		report.Errors = append(report.Errors, fmt.Sprintf("capture retries continued after recovery: %d generation changes", retriesAfterRecovery))
	}
	report.OverloadPass = len(report.Errors) == 0
	writePerformanceReport(t, env, "performance-overload.json", report)
	for _, failure := range report.Errors {
		t.Error(failure)
	}
}

func requirePerformanceCluster(t *testing.T) *clusterEnv {
	t.Helper()
	if os.Getenv("KUBECAP_E2E_PERFORMANCE") != "1" {
		t.Skip("performance verification is opt-in: set KUBECAP_E2E_PERFORMANCE=1")
	}
	return requireCluster(t)
}

func durationEnvironment(t *testing.T, name string, fallback time.Duration) time.Duration {
	t.Helper()
	if value := os.Getenv(name); value != "" {
		parsed, err := time.ParseDuration(value)
		if err != nil || parsed <= 0 {
			t.Fatalf("invalid %s=%q", name, value)
		}
		return parsed
	}
	return fallback
}

func intEnvironment(t *testing.T, name string, fallback int) int {
	t.Helper()
	if value := os.Getenv(name); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed <= 0 {
			t.Fatalf("invalid %s=%q", name, value)
		}
		return parsed
	}
	return fallback
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func (e *clusterEnv) StartPerformanceTraffic(t *testing.T, policyName string, replicas, generatorPPS int, oneWay bool) []kubecapv1.CaptureSession {
	t.Helper()
	e.Kubectl(t, nil, "-n", "shop", "scale", "deployment/traffic", "--replicas=0")
	e.Kubectl(t, nil, "-n", "shop", "scale", "deployment/web", fmt.Sprintf("--replicas=%d", replicas))
	e.Kubectl(t, nil, "-n", "shop", "rollout", "status", "deployment/web", "--timeout=300s")
	policy := rolloutPolicy(policyName, "Deployment", "web", "ebpf", true)
	e.ApplyPolicy(t, policy)
	oneWayValue := "0"
	if oneWay {
		oneWayValue = "1"
	}
	manifest := fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: performance-traffic
  namespace: shop
spec:
  replicas: 0
  selector:
    matchLabels:
      app: performance-traffic
  template:
    metadata:
      labels:
        app: performance-traffic
    spec:
      automountServiceAccountToken: false
      containers:
        - name: traffic
          image: kubecap-e2e-workload:test
          imagePullPolicy: Never
          command: ["/workload"]
          args: ["generate"]
          env:
            - {name: UDP_ONLY, value: "1"}
            - {name: UDP_ONE_WAY, value: %q}
            - {name: UDP_TARGET, value: "web.shop.svc:9091"}
            - {name: RATE, value: %q}
            - {name: PACKET_SIZE, value: "1024"}
            - {name: WORKERS, value: "16"}
          resources:
            requests: {cpu: 50m, memory: 16Mi}
`, oneWayValue, strconv.Itoa(generatorPPS))
	e.Kubectl(t, []byte(manifest), "apply", "-f", "-")
	t.Cleanup(func() {
		_, _ = e.kubectl(context.Background(), nil, "-n", "shop", "delete", "deployment/performance-traffic", "--ignore-not-found", "--wait=false")
		_, _ = e.kubectl(context.Background(), nil, "-n", "shop", "scale", "deployment/web", "--replicas=2")
		_, _ = e.kubectl(context.Background(), nil, "-n", "shop", "scale", "deployment/traffic", "--replicas=1")
	})
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		var result []kubecapv1.CaptureSession
		for _, pod := range e.Pods(t, "shop", "app=web") {
			if !podReady(pod) {
				continue
			}
			for _, session := range e.Sessions(t, "shop") {
				if session.Spec.PolicyRef == policyName && session.Spec.PodUID == string(pod.UID) && session.Status.Phase == "Running" && session.Status.SessionID != "" {
					result = append(result, session)
				}
			}
		}
		if len(result) == replicas {
			return result
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("policy %s did not produce %d Running Sessions", policyName, replicas)
	return nil
}

type liveStatistics struct {
	ClockDomain     string  `json:"clockDomain"`
	Sessions        int     `json:"sessions"`
	Samples         int     `json:"samples"`
	Negative        uint64  `json:"negative"`
	MinNs           int64   `json:"minNs"`
	P95Ns           int64   `json:"p95Ns"`
	MaxNs           int64   `json:"maxNs"`
	MeanPacketBytes float64 `json:"meanPacketBytes"`
	ReadErrors      uint64  `json:"readErrors"`
}

type liveRecorder struct {
	env       *clusterEnv
	podName   string
	closeOnce sync.Once
}

// StartLiveRecorder runs the WebSocket client in the Kind Linux VM. Capture
// timestamps and receipt timestamps therefore use the same kernel clock.
func (e *clusterEnv) StartLiveRecorder(t *testing.T, sessions []kubecapv1.CaptureSession, warmup, duration time.Duration) (*liveRecorder, error) {
	t.Helper()
	token := strings.TrimSpace(string(e.Kubectl(t, nil, "-n", "shop", "create", "token", "viewpayload", "--duration=2h")))
	ids := make([]string, 0, len(sessions))
	for _, session := range sessions {
		ids = append(ids, session.Status.SessionID)
	}
	name := fmt.Sprintf("live-latency-%d", time.Now().UnixNano())
	manifest := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: ingress-nginx
  labels:
    app.kubernetes.io/name: ingress-nginx
    kubecap.io/e2e: live-latency
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  containers:
    - name: live-latency
      image: kubecap-e2e-workload:test
      imagePullPolicy: Never
      command: ["/workload"]
      args: ["live"]
      env:
        - {name: LIVE_SERVER, value: "http://kubecap-server.kubecap.svc:8080"}
        - {name: LIVE_NAMESPACE, value: "shop"}
        - {name: LIVE_SESSIONS, value: %q}
        - {name: LIVE_WARMUP, value: %q}
        - {name: LIVE_DURATION, value: %q}
        - {name: KUBECAP_TOKEN, value: %q}
      resources:
        requests: {cpu: 100m, memory: 64Mi}
`, name, strings.Join(ids, ","), warmup.String(), duration.String(), token)
	e.Kubectl(t, []byte(manifest), "apply", "-f", "-")
	return &liveRecorder{env: e, podName: name}, nil
}

func (r *liveRecorder) Close() {
	r.closeOnce.Do(func() {
		_, _ = r.env.kubectl(context.Background(), nil, "-n", "ingress-nginx", "delete", "pod", r.podName, "--ignore-not-found", "--wait=false")
	})
}

func (r *liveRecorder) Statistics(t *testing.T) liveStatistics {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		output := r.env.Kubectl(t, nil, "-n", "ingress-nginx", "get", "pod", r.podName, "-o", "json")
		var pod corev1.Pod
		if err := json.Unmarshal(output, &pod); err != nil {
			t.Fatal(err)
		}
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			logs := r.env.Kubectl(t, nil, "-n", "ingress-nginx", "logs", r.podName)
			var statistics liveStatistics
			if err := json.Unmarshal(logs, &statistics); err != nil {
				t.Fatalf("decode in-VM live statistics: %v; output=%s", err, logs)
			}
			return statistics
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("in-VM live recorder %s did not finish", r.podName)
	return liveStatistics{}
}

type memorySample struct {
	Elapsed  string `json:"elapsed"`
	RSSBytes uint64 `json:"rssBytes"`
}

func (e *clusterEnv) ServerRSSBytes(t *testing.T) uint64 {
	t.Helper()
	pods := e.Pods(t, "kubecap", "app.kubernetes.io/name=kubecap-server")
	if len(pods) == 0 {
		t.Fatal("no Server Pod for RSS measurement")
	}
	agent := e.AgentOnNode(t, pods[0].Spec.NodeName)
	script := `total=0; found=0; for proc in /proc/[0-9]*; do if test -r "$proc/cmdline" && tr '\000' ' ' < "$proc/cmdline" | grep -q '^/usr/local/bin/kubecap-server '; then found=1; while read key value rest; do if test "$key" = VmRSS:; then total=$((total + value)); fi; done < "$proc/status"; fi; done; if test "$found" = 1; then echo "$total"; else exit 1; fi`
	output := e.Kubectl(t, nil, "-n", "kubecap", "exec", agent.Name, "--", "sh", "-c", script)
	kib, err := strconv.ParseUint(strings.TrimSpace(string(output)), 10, 64)
	if err != nil {
		t.Fatalf("invalid Server VmRSS output %q: %v", output, err)
	}
	return kib * 1024
}

func (e *clusterEnv) SampleServerRSS(t *testing.T, duration, interval time.Duration) []memorySample {
	t.Helper()
	start := time.Now()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	samples := []memorySample{{Elapsed: "0s", RSSBytes: e.ServerRSSBytes(t)}}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	for {
		select {
		case <-ticker.C:
			samples = append(samples, memorySample{Elapsed: time.Since(start).String(), RSSBytes: e.ServerRSSBytes(t)})
		case <-timer.C:
			return append(samples, memorySample{Elapsed: time.Since(start).String(), RSSBytes: e.ServerRSSBytes(t)})
		}
	}
}

func memoryStatistics(samples []memorySample) (uint64, bool) {
	var maximum uint64
	monotonic := len(samples) >= 3
	for index, sample := range samples {
		if sample.RSSBytes > maximum {
			maximum = sample.RSSBytes
		}
		if index > 0 && sample.RSSBytes <= samples[index-1].RSSBytes {
			monotonic = false
		}
	}
	return maximum, monotonic
}

type counterSnapshot struct {
	SessionID  string `json:"sessionID"`
	PodUID     string `json:"podUID"`
	Generation uint64 `json:"generation"`
	Received   uint64 `json:"received"`
	Written    uint64 `json:"written"`
	Dropped    uint64 `json:"dropped"`
}

func (e *clusterEnv) PolicyCounters(t *testing.T, namespace, policy string) []counterSnapshot {
	t.Helper()
	var result []counterSnapshot
	for _, session := range e.Sessions(t, namespace) {
		if session.Spec.PolicyRef == policy && session.Status.Phase == "Running" {
			result = append(result, counterSnapshot{SessionID: session.Status.SessionID, PodUID: session.Spec.PodUID, Generation: session.Status.Generation, Received: session.Status.Received, Written: session.Status.Written, Dropped: session.Status.Dropped})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].SessionID < result[j].SessionID })
	return result
}

func totalDrops(counters []counterSnapshot) uint64 {
	var total uint64
	for _, counter := range counters {
		total += counter.Dropped
	}
	return total
}

func totalGeneration(counters []counterSnapshot) uint64 {
	var total uint64
	for _, counter := range counters {
		total += counter.Generation
	}
	return total
}

func counterRate(start, end []counterSnapshot, elapsed time.Duration) float64 {
	starts := map[string]uint64{}
	for _, counter := range start {
		starts[counter.SessionID] = counter.Received
	}
	var delta uint64
	for _, counter := range end {
		if counter.Received >= starts[counter.SessionID] {
			delta += counter.Received - starts[counter.SessionID]
		}
	}
	if elapsed <= 0 {
		return 0
	}
	return float64(delta) / elapsed.Seconds()
}

func counterDropDelta(start, end []counterSnapshot) uint64 {
	starts := map[string]uint64{}
	for _, counter := range start {
		starts[counter.SessionID] = counter.Dropped
	}
	var delta uint64
	for _, counter := range end {
		initial := starts[counter.SessionID]
		if counter.Dropped >= initial {
			delta += counter.Dropped - initial
		} else {
			// A reset/replacement starts a new counter interval.
			delta += counter.Dropped
		}
	}
	return delta
}

func (e *clusterEnv) APIDropsEqual(t *testing.T, client *apiClient, policy string, expected []counterSnapshot) bool {
	t.Helper()
	response := client.Do(t, http.MethodGet, "/api/v1/sessions", map[string]string{"namespace": "shop"}, nil)
	if response.Status != http.StatusOK {
		return false
	}
	var result struct {
		Sessions []kubecapv1.CaptureSession `json:"sessions"`
	}
	if json.Unmarshal(response.Body, &result) != nil {
		return false
	}
	actual := map[string]uint64{}
	for _, session := range result.Sessions {
		if session.Spec.PolicyRef == policy && session.Status.Phase == "Running" {
			actual[session.Status.SessionID] = session.Status.Dropped
		}
	}
	if len(actual) != len(expected) {
		return false
	}
	for _, counter := range expected {
		if actual[counter.SessionID] != counter.Dropped {
			return false
		}
	}
	return true
}

func (e *clusterEnv) WaitPerformanceCountersMatch(t *testing.T, client *apiClient, policy string) bool {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		counters := e.PolicyCounters(t, "shop", policy)
		if len(counters) != 0 && e.APIDropsEqual(t, client, policy, counters) {
			return true
		}
		time.Sleep(2 * time.Second)
	}
	return false
}

type performanceReport struct {
	Scenario                       string            `json:"scenario"`
	AcceptanceEligible             bool              `json:"acceptanceEligible"`
	AcceptancePass                 bool              `json:"acceptancePass"`
	OverloadPass                   bool              `json:"overloadPass"`
	TargetCapturedPPS              int               `json:"targetCapturedPPS"`
	ObservedCapturedPPS            float64           `json:"observedCapturedPPS"`
	Duration                       string            `json:"duration"`
	Warmup                         string            `json:"warmup,omitempty"`
	Architecture                   string            `json:"architecture"`
	Kernel                         string            `json:"kernel"`
	BTF                            string            `json:"btf"`
	CNI                            string            `json:"cni"`
	ClickHouse                     string            `json:"clickhouse"`
	Nodes                          json.RawMessage   `json:"nodes"`
	LivePackets                    int               `json:"livePackets"`
	LiveP95Latency                 string            `json:"liveP95Latency"`
	MeanPacketBytes                float64           `json:"meanPacketBytes"`
	NegativeLatencySamples         uint64            `json:"negativeLatencySamples"`
	LiveClockDomain                string            `json:"liveClockDomain"`
	LiveMinLatency                 string            `json:"liveMinLatency"`
	LiveMaxLatency                 string            `json:"liveMaxLatency"`
	LiveReadErrors                 uint64            `json:"liveReadErrors"`
	MaxServerRSSBytes              uint64            `json:"maxServerRSSBytes"`
	PostWarmupMonotonicGrowth      bool              `json:"postWarmupMonotonicGrowth"`
	MemorySamples                  []memorySample    `json:"memorySamples"`
	StartCounters                  []counterSnapshot `json:"startCounters,omitempty"`
	EndCounters                    []counterSnapshot `json:"endCounters"`
	TotalReportedDrops             uint64            `json:"totalReportedDrops"`
	InternalQueueDropsKnown        bool              `json:"internalQueueDropsKnown"`
	InternalQueueDrops             uint64            `json:"internalQueueDrops"`
	DropCounterScope               string            `json:"dropCounterScope"`
	APIDropsMatch                  bool              `json:"apiDropsMatch"`
	QueueCapacityPerSession        int               `json:"queueCapacityPerSession,omitempty"`
	MaxObservedGeneration          uint64            `json:"maxObservedGeneration,omitempty"`
	GenerationChangesAfterRecovery uint64            `json:"generationChangesAfterRecovery,omitempty"`
	Errors                         []string          `json:"errors"`
}

func (e *clusterEnv) PerformanceReport(t *testing.T, scenario string, eligible bool, pps int, duration time.Duration, memory []memorySample) performanceReport {
	t.Helper()
	nodes := e.Kubectl(t, nil, "get", "nodes", "-o", "json")
	var agent corev1.Pod
	for _, pod := range e.Pods(t, "kubecap", "app.kubernetes.io/name=kubecap-agent") {
		if podReady(pod) {
			agent = pod
			break
		}
	}
	kernel := strings.TrimSpace(string(e.Kubectl(t, nil, "-n", "kubecap", "exec", agent.Name, "--", "uname", "-a")))
	btf := string(e.Kubectl(t, nil, "-n", "kubecap", "exec", agent.Name, "--", "sh", "-c", "if test -r /sys/kernel/btf/vmlinux; then echo available; else echo unavailable; fi"))
	clickhouse := strings.TrimSpace(string(e.Kubectl(t, nil, "-n", "kubecap", "get", "statefulset/kubecap-clickhouse", "-o", "jsonpath={.spec.template.spec.containers[0].image}")))
	return performanceReport{Scenario: scenario, AcceptanceEligible: eligible, TargetCapturedPPS: pps, Duration: duration.String(), Architecture: runtime.GOARCH, Kernel: kernel, BTF: strings.TrimSpace(btf), CNI: "kindnet", ClickHouse: clickhouse, Nodes: json.RawMessage(nodes), MemorySamples: memory, DropCounterScope: "CaptureSession.status.dropped aggregate: agent rate/ring-buffer/queue plus ingest queue/abandoned/write drops; zero rules out every component", Errors: []string{}}
}

func writePerformanceReport(t *testing.T, env *clusterEnv, name string, report performanceReport) {
	t.Helper()
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(env.artifacts, name)
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("performance evidence: %s", path)
}
