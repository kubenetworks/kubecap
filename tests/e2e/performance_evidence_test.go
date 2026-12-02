//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	corev1 "k8s.io/api/core/v1"
)

type counterSnapshot struct {
	SessionID  string `json:"sessionID"`
	Name       string `json:"name,omitempty"`
	PodUID     string `json:"podUID"`
	Phase      string `json:"phase"`
	Generation uint64 `json:"generation"`
	Received   uint64 `json:"received"`
	Written    uint64 `json:"written"`
	Dropped    uint64 `json:"dropped"`
}

type counterTotals struct {
	Received uint64 `json:"received"`
	Written  uint64 `json:"written"`
	Dropped  uint64 `json:"dropped"`
}

type metricEvidence struct {
	AgentReceived      uint64            `json:"agentReceived"`
	AgentDropped       map[string]uint64 `json:"agentDropped"`
	IngestReceived     uint64            `json:"ingestReceived"`
	IngestWritten      uint64            `json:"ingestWritten"`
	IngestDropped      map[string]uint64 `json:"ingestDropped"`
	QueueDepth         map[string]int    `json:"queueDepth"`
	ClickHouseAccepted uint64            `json:"clickHouseAccepted"`
	WriteCalls         uint64            `json:"writeCalls"`
	WriteAttempts      uint64            `json:"writeAttempts"`
	WriteFailures      uint64            `json:"writeFailures"`
	WebSocketGaps      map[string]uint64 `json:"webSocketGaps"`
}

type evidenceBoundary struct {
	Sessions []counterSnapshot `json:"sessions"`
	API      []counterSnapshot `json:"api"`
	UI       []counterSnapshot `json:"ui"`
	Metrics  metricEvidence    `json:"metrics"`
}

func snapshotsByID(snapshots []counterSnapshot) (map[string]counterSnapshot, error) {
	result := make(map[string]counterSnapshot, len(snapshots))
	for _, snapshot := range snapshots {
		if snapshot.SessionID == "" {
			return nil, fmt.Errorf("Session with empty ID: %#v", snapshot)
		}
		if _, exists := result[snapshot.SessionID]; exists {
			return nil, fmt.Errorf("duplicate Session ID %q", snapshot.SessionID)
		}
		result[snapshot.SessionID] = snapshot
	}
	return result, nil
}

func stableSessionCounters(baseline, current []counterSnapshot) error {
	expected, err := snapshotsByID(baseline)
	if err != nil {
		return err
	}
	actual, err := snapshotsByID(current)
	if err != nil {
		return err
	}
	if len(actual) != len(expected) {
		return fmt.Errorf("Session count=%d, want %d", len(actual), len(expected))
	}
	for id, before := range expected {
		after, exists := actual[id]
		if !exists {
			return fmt.Errorf("Session %s is missing", id)
		}
		if after.PodUID != before.PodUID || after.Generation != before.Generation {
			return fmt.Errorf("Session %s identity/generation changed: Pod %q->%q generation %d->%d", id, before.PodUID, after.PodUID, before.Generation, after.Generation)
		}
		if after.Phase != "Running" {
			return fmt.Errorf("Session %s phase=%s received=%d written=%d dropped=%d", id, after.Phase, after.Received, after.Written, after.Dropped)
		}
	}
	return nil
}

func sessionCounterDeltas(start, end []counterSnapshot) (map[string]counterTotals, error) {
	if err := stableSessionCounters(start, end); err != nil {
		return nil, err
	}
	starts, _ := snapshotsByID(start)
	result := make(map[string]counterTotals, len(end))
	for _, after := range end {
		before := starts[after.SessionID]
		if after.Received < before.Received || after.Written < before.Written || after.Dropped < before.Dropped {
			return nil, fmt.Errorf("Session %s counters regressed: start=%#v end=%#v", after.SessionID, before, after)
		}
		result[after.SessionID] = counterTotals{Received: after.Received - before.Received, Written: after.Written - before.Written, Dropped: after.Dropped - before.Dropped}
	}
	return result, nil
}

func sumCounterDeltas(deltas map[string]counterTotals) counterTotals {
	var total counterTotals
	for _, delta := range deltas {
		total.Received += delta.Received
		total.Written += delta.Written
		total.Dropped += delta.Dropped
	}
	return total
}

func uint64Delta(start, end uint64, name string) (uint64, error) {
	if end < start {
		return 0, fmt.Errorf("%s regressed from %d to %d", name, start, end)
	}
	return end - start, nil
}

func mapDeltaSum(start, end map[string]uint64, name string) (uint64, map[string]uint64, error) {
	keys := map[string]bool{}
	for key := range start {
		keys[key] = true
	}
	for key := range end {
		keys[key] = true
	}
	deltas := map[string]uint64{}
	var total uint64
	for key := range keys {
		delta, err := uint64Delta(start[key], end[key], name+"."+key)
		if err != nil {
			return 0, nil, err
		}
		deltas[key] = delta
		total += delta
	}
	return total, deltas, nil
}

func reconcileCounterEvidence(start, end []counterSnapshot, startMetrics, endMetrics metricEvidence) error {
	deltas, err := sessionCounterDeltas(start, end)
	if err != nil {
		return err
	}
	return reconcileMetricEvidence(sumCounterDeltas(deltas), startMetrics, endMetrics)
}

func reconcileCounterEvidenceAcrossReconnect(start, end []counterSnapshot, startMetrics, endMetrics metricEvidence) error {
	deltas, err := sessionDeltasAcrossReconnect(start, end)
	if err != nil {
		return err
	}
	return reconcileMetricEvidence(sumCounterDeltas(deltas), startMetrics, endMetrics)
}

func reconcileMetricEvidence(totals counterTotals, startMetrics, endMetrics metricEvidence) error {
	agentDropped, _, err := mapDeltaSum(startMetrics.AgentDropped, endMetrics.AgentDropped, "agent drops")
	if err != nil {
		return err
	}
	ingestDropped, _, err := mapDeltaSum(startMetrics.IngestDropped, endMetrics.IngestDropped, "ingest drops")
	if err != nil {
		return err
	}
	agentReceived, err := uint64Delta(startMetrics.AgentReceived, endMetrics.AgentReceived, "Agent received")
	if err != nil {
		return err
	}
	ingestReceived, err := uint64Delta(startMetrics.IngestReceived, endMetrics.IngestReceived, "ingest received")
	if err != nil {
		return err
	}
	ingestWritten, err := uint64Delta(startMetrics.IngestWritten, endMetrics.IngestWritten, "ingest written")
	if err != nil {
		return err
	}
	if totals.Received < agentDropped || totals.Dropped < agentDropped {
		return fmt.Errorf("Session deltas received=%d dropped=%d cannot contain Agent drops=%d", totals.Received, totals.Dropped, agentDropped)
	}
	if want := totals.Received - agentDropped; agentReceived != want {
		return fmt.Errorf("Agent RPC received delta=%d, want Session received %d - Agent drops %d = %d", agentReceived, totals.Received, agentDropped, want)
	}
	if ingestReceived != agentReceived {
		return fmt.Errorf("ingest received delta=%d, Agent RPC delta=%d", ingestReceived, agentReceived)
	}
	if ingestWritten != totals.Written {
		return fmt.Errorf("ingest Written delta=%d, Session Written delta=%d", ingestWritten, totals.Written)
	}
	if want := totals.Dropped - agentDropped; ingestDropped != want {
		return fmt.Errorf("ingest drop delta=%d, want Session drops %d - Agent drops %d = %d", ingestDropped, totals.Dropped, agentDropped, want)
	}
	if ingestReceived != ingestWritten+ingestDropped {
		return fmt.Errorf("settled ingestion conservation failed: received=%d written=%d dropped=%d", ingestReceived, ingestWritten, ingestDropped)
	}
	return nil
}

func compareCounterViews(name string, expected, actual []counterSnapshot) error {
	want, err := snapshotsByID(expected)
	if err != nil {
		return err
	}
	got, err := snapshotsByID(actual)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if len(got) != len(want) {
		return fmt.Errorf("%s Session count=%d, want %d", name, len(got), len(want))
	}
	for id, before := range want {
		after, exists := got[id]
		if !exists {
			return fmt.Errorf("%s omitted Session %s", name, id)
		}
		if after.Generation != before.Generation || after.Phase != before.Phase || after.Received != before.Received || after.Written != before.Written || after.Dropped != before.Dropped {
			return fmt.Errorf("%s Session %s mismatch: Session=%#v %s=%#v", name, id, before, name, after)
		}
	}
	return nil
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

func counterRate(start, end []counterSnapshot, elapsed time.Duration) (float64, error) {
	deltas, err := sessionCounterDeltas(start, end)
	if err != nil {
		return 0, err
	}
	if elapsed <= 0 {
		return 0, fmt.Errorf("non-positive measurement interval %s", elapsed)
	}
	return float64(sumCounterDeltas(deltas).Received) / elapsed.Seconds(), nil
}

func counterDropDelta(start, end []counterSnapshot) uint64 {
	deltas, err := sessionCounterDeltas(start, end)
	if err != nil {
		return 0
	}
	return sumCounterDeltas(deltas).Dropped
}

func validateOutageRecovery(preOutage, duringOutage, recovered []counterSnapshot, visiblePackets int) error {
	if len(preOutage) == 0 || len(duringOutage) != len(preOutage) || len(recovered) != len(preOutage) {
		return fmt.Errorf("outage Session counts pre/during/recovered=%d/%d/%d", len(preOutage), len(duringOutage), len(recovered))
	}
	pre, _ := snapshotsByID(preOutage)
	outage, _ := snapshotsByID(duringOutage)
	post, _ := snapshotsByID(recovered)
	for id, before := range pre {
		during, ok := outage[id]
		if !ok || during.Dropped <= before.Dropped {
			return fmt.Errorf("Session %s has no new outage drop delta: pre=%#v during=%#v", id, before, during)
		}
		after, ok := post[id]
		if !ok || after.Written <= during.Written {
			return fmt.Errorf("Session %s has no post-recovery Written increase: during=%#v recovered=%#v", id, during, after)
		}
	}
	if visiblePackets != len(preOutage) {
		return fmt.Errorf("post-recovery query-visible Session count=%d, want %d", visiblePackets, len(preOutage))
	}
	return nil
}

func (e *clusterEnv) PolicyCounters(t *testing.T, namespace, policy string) []counterSnapshot {
	t.Helper()
	var result []counterSnapshot
	for _, session := range e.Sessions(t, namespace) {
		if session.Spec.PolicyRef == policy && session.Status.SessionID != "" {
			result = append(result, counterSnapshot{
				SessionID: session.Status.SessionID, Name: session.Name, PodUID: session.Spec.PodUID, Phase: session.Status.Phase,
				Generation: session.Status.Generation, Received: session.Status.Received, Written: session.Status.Written, Dropped: session.Status.Dropped,
			})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].SessionID < result[j].SessionID })
	return result
}

func (e *clusterEnv) APISessionCounters(t *testing.T, client *apiClient, policy string) []counterSnapshot {
	t.Helper()
	response := client.Do(t, http.MethodGet, "/api/v1/sessions", map[string]string{"namespace": "shop"}, nil)
	if response.Status != http.StatusOK {
		t.Fatalf("Session API returned %d: %s", response.Status, response.Body)
	}
	var result struct {
		Sessions []kubecapv1.CaptureSession `json:"sessions"`
	}
	if err := json.Unmarshal(response.Body, &result); err != nil {
		t.Fatal(err)
	}
	var counters []counterSnapshot
	for _, session := range result.Sessions {
		if session.Spec.PolicyRef == policy && session.Status.SessionID != "" {
			counters = append(counters, counterSnapshot{SessionID: session.Status.SessionID, Name: session.Name, PodUID: session.Spec.PodUID, Phase: session.Status.Phase, Generation: session.Status.Generation, Received: session.Status.Received, Written: session.Status.Written, Dropped: session.Status.Dropped})
		}
	}
	sort.Slice(counters, func(i, j int) bool { return counters[i].SessionID < counters[j].SessionID })
	return counters
}

func startPortForward(t *testing.T, env *clusterEnv, namespace, resource string, remotePort int) (string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	command := exec.CommandContext(ctx, "kubectl", "--kubeconfig", env.kubeconfig, "-n", namespace, "port-forward", "--address", "127.0.0.1", resource, fmt.Sprintf("0:%d", remotePort))
	stdout, err := command.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	lines := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			default:
			}
		}
	}()
	waitResult := make(chan error, 1)
	go func() {
		err := command.Wait()
		if ctx.Err() == nil {
			t.Logf("port-forward %s/%s exited unexpectedly: %v; stderr=%s", namespace, resource, err, stderr.String())
		}
		waitResult <- err
	}()
	var localURL string
	deadline := time.After(30 * time.Second)
	for localURL == "" {
		select {
		case line := <-lines:
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == "Forwarding" && strings.HasPrefix(fields[2], "127.0.0.1:") {
				localURL = "http://" + fields[2]
			}
		case err := <-waitResult:
			t.Fatalf("port-forward %s/%s exited before readiness: %v; stderr=%s", namespace, resource, err, stderr.String())
		case <-deadline:
			cancel()
			<-waitResult
			t.Fatalf("port-forward %s/%s did not become ready: %s", namespace, resource, stderr.String())
		}
	}
	var once sync.Once
	closeForward := func() {
		once.Do(func() {
			cancel()
			<-waitResult
		})
	}
	return localURL, closeForward
}

func (e *clusterEnv) StartMetricsForward(t *testing.T) string {
	t.Helper()
	pods := e.Pods(t, "kubecap", "app.kubernetes.io/name=kubecap-server")
	if len(pods) != 1 || pods[0].Status.PodIP == "" {
		t.Fatalf("Server Pods/IP evidence=%#v, want one", pods)
	}
	name := fmt.Sprintf("metrics-evidence-%d", time.Now().UnixNano())
	manifest := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: kubecap
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  containers:
    - name: metrics-relay
      image: kubecap-e2e-workload:test
      imagePullPolicy: Never
      command: ["/workload"]
      args: ["metrics-proxy"]
      ports:
        - {name: control, containerPort: 18080}
      readinessProbe:
        httpGet: {path: /readyz, port: 18080}
        periodSeconds: 1
        timeoutSeconds: 1
        failureThreshold: 120
      env:
        - {name: METRICS_TARGET, value: %q}
        - {name: METRICS_CONTROL, value: ":18080"}
`, name, "http://"+pods[0].Status.PodIP+":9090")
	e.Kubectl(t, []byte(manifest), "apply", "-f", "-")
	t.Cleanup(func() {
		_, _ = e.kubectl(context.Background(), nil, "-n", "kubecap", "delete", "pod", name, "--ignore-not-found", "--wait=false")
	})
	e.WaitReadyPod(t, "kubecap", name)
	address, closeForward := startPortForward(t, e, "kubecap", "pod/"+name, 18080)
	t.Cleanup(closeForward)
	return address
}

func (e *clusterEnv) WaitReadyPod(t *testing.T, namespace, name string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		output := e.Kubectl(t, nil, "-n", namespace, "get", "pod", name, "-o", "json")
		var pod corev1.Pod
		if err := json.Unmarshal(output, &pod); err != nil {
			t.Fatal(err)
		}
		if podReady(pod) {
			return
		}
		if pod.Status.Phase == corev1.PodFailed {
			t.Fatalf("Pod %s/%s failed before readiness", namespace, name)
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("Pod %s/%s did not become Ready", namespace, name)
}

func (e *clusterEnv) Metrics(t *testing.T, address, artifactName string) metricEvidence {
	t.Helper()
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Get(strings.TrimRight(address, "/") + "/metrics")
	if err != nil {
		t.Fatalf("read independent Server metrics: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("metrics status=%d error=%v body=%s", response.StatusCode, err, body)
	}
	if artifactName != "" {
		if err := os.WriteFile(filepath.Join(e.artifacts, artifactName), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var parser expfmt.TextParser
	families, err := parser.TextToMetricFamilies(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("parse Server metrics: %v", err)
	}
	result := metricEvidence{AgentDropped: map[string]uint64{}, IngestDropped: map[string]uint64{}, QueueDepth: map[string]int{}, WebSocketGaps: map[string]uint64{}}
	required := []string{"kubecap_packets_received_total", "kubecap_packets_written_total", "kubecap_ingest_received_total", "kubecap_clickhouse_accepted_records_total", "kubecap_clickhouse_write_calls_total", "kubecap_clickhouse_write_attempts_total", "kubecap_websocket_gaps_total"}
	for _, name := range required {
		if families[name] == nil {
			t.Fatalf("required independent metric %s is missing", name)
		}
	}
	for name, family := range families {
		for _, metric := range family.Metric {
			value := metricValue(metric)
			switch name {
			case "kubecap_packets_received_total":
				result.AgentReceived += uint64(value)
			case "kubecap_packets_dropped_total":
				result.AgentDropped[labelValue(metric, "reason")] += uint64(value)
			case "kubecap_ingest_received_total":
				result.IngestReceived += uint64(value)
			case "kubecap_packets_written_total":
				result.IngestWritten += uint64(value)
			case "kubecap_ingest_dropped_total":
				result.IngestDropped[labelValue(metric, "reason")] += uint64(value)
			case "kubecap_ingest_queue_depth":
				result.QueueDepth[labelValue(metric, "session")] = int(value)
			case "kubecap_websocket_gaps_total":
				result.WebSocketGaps[labelValue(metric, "session")] += uint64(value)
			case "kubecap_clickhouse_accepted_records_total":
				if labelValue(metric, "table") == "packets" {
					result.ClickHouseAccepted += uint64(value)
				}
			case "kubecap_clickhouse_write_calls_total":
				result.WriteCalls += uint64(value)
			case "kubecap_clickhouse_write_attempts_total":
				result.WriteAttempts += uint64(value)
				if labelValue(metric, "result") == "failure" {
					result.WriteFailures += uint64(value)
				}
			}
		}
	}
	return result
}

func metricValue(metric *dto.Metric) float64 {
	if metric.Counter != nil {
		return metric.Counter.GetValue()
	}
	if metric.Gauge != nil {
		return metric.Gauge.GetValue()
	}
	return 0
}

func labelValue(metric *dto.Metric, name string) string {
	for _, label := range metric.Label {
		if label.GetName() == name {
			return label.GetValue()
		}
	}
	return ""
}

func (e *clusterEnv) SettledBoundary(t *testing.T, policy string, expected []counterSnapshot, metricsAddress string, artifactPrefix string) evidenceBoundary {
	t.Helper()
	client := e.Login(t, "viewpayload", e.baseURL)
	deadline := time.Now().Add(2 * time.Minute)
	stableReads := 0
	var previousSessions []counterSnapshot
	var previousMetrics metricEvidence
	for time.Now().Before(deadline) {
		sessions := e.PolicyCounters(t, "shop", policy)
		metrics := e.Metrics(t, metricsAddress, "")
		queuesEmpty := true
		for _, session := range expected {
			if metrics.QueueDepth[session.SessionID] != 0 {
				queuesEmpty = false
			}
		}
		stabilityErr := stableSessionCounters(expected, sessions)
		sessionsStable := reflect.DeepEqual(sessions, previousSessions)
		metricsStable := reflect.DeepEqual(metrics, previousMetrics)
		if stabilityErr == nil && queuesEmpty && sessionsStable && metricsStable {
			stableReads++
		} else {
			if previousSessions != nil {
				t.Logf("settling %s: sessionErr=%v queuesEmpty=%t sessionsStable=%t metricsStable=%t Agent=%d->%d ingest=%d->%d Written=%d->%d calls=%d->%d attempts=%d->%d", policy, stabilityErr, queuesEmpty, sessionsStable, metricsStable, previousMetrics.AgentReceived, metrics.AgentReceived, previousMetrics.IngestReceived, metrics.IngestReceived, previousMetrics.IngestWritten, metrics.IngestWritten, previousMetrics.WriteCalls, metrics.WriteCalls, previousMetrics.WriteAttempts, metrics.WriteAttempts)
			}
			stableReads = 0
		}
		previousSessions, previousMetrics = sessions, metrics
		if stableReads < 2 {
			time.Sleep(2 * time.Second)
			continue
		}
		api := e.APISessionCounters(t, client, policy)
		ui := e.UICounters(t, expected)
		finalSessions := e.PolicyCounters(t, "shop", policy)
		finalMetrics := e.Metrics(t, metricsAddress, artifactPrefix+"-metrics.txt")
		if reflect.DeepEqual(sessions, finalSessions) && reflect.DeepEqual(metrics, finalMetrics) {
			boundary := evidenceBoundary{Sessions: finalSessions, API: api, UI: ui, Metrics: finalMetrics}
			if err := compareCounterViews("API", finalSessions, api); err != nil {
				t.Fatal(err)
			}
			if err := compareCounterViews("UI", finalSessions, ui); err != nil {
				t.Fatal(err)
			}
			return boundary
		}
		stableReads = 0
	}
	t.Fatalf("policy %s did not reach a settled counter/queue boundary with API and UI", policy)
	return evidenceBoundary{}
}

func (e *clusterEnv) UICounters(t *testing.T, expected []counterSnapshot) []counterSnapshot {
	t.Helper()
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("node is required for real Playwright UI counter verification")
	}
	playwright := filepath.Join(e.root, "web", "node_modules", "playwright", "index.mjs")
	if _, err := os.Stat(playwright); err != nil {
		t.Fatalf("Playwright is required for UI counter verification: %v", err)
	}
	token := strings.TrimSpace(string(e.Kubectl(t, nil, "-n", "shop", "create", "token", "viewpayload", "--duration=15m")))
	ids := make([]string, 0, len(expected))
	for _, session := range expected {
		ids = append(ids, session.SessionID)
	}
	encodedIDs, _ := json.Marshal(ids)
	const script = `
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE);
const ids = JSON.parse(process.env.UI_SESSIONS);
const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  await page.goto(process.env.UI_URL);
  await page.getByLabel(/kubernetes token/i).fill(process.env.UI_TOKEN);
  await page.getByRole('button', { name: /sign in/i }).click();
  await page.getByText(/signed in as/i).waitFor();
  await page.getByLabel(/^namespace$/i).fill('shop');
  await page.getByRole('button', { name: /apply filters/i }).click();
  const result = [];
  for (const id of ids) {
    await page.getByLabel(/capture session/i).selectOption(id);
    await page.waitForFunction((wanted) => {
      const select = document.querySelector('[data-testid="capture-session"]');
      return select && select.value === wanted && document.querySelector('[data-testid="session-received"]');
    }, id);
    const number = async (name) => Number(await page.getByTestId(name).textContent());
    result.push({
      sessionID: id,
      phase: await page.getByTestId('session-phase').textContent(),
      generation: await number('session-generation'),
      received: await number('session-received'),
      written: await number('session-written'),
      dropped: await number('session-dropped'),
    });
  }
  console.log(JSON.stringify(result));
} finally {
  await browser.close();
}
`
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, nodePath, "--input-type=module", "-e", script)
	command.Env = append(os.Environ(), "PLAYWRIGHT_MODULE="+playwright, "UI_URL="+e.baseURL, "UI_TOKEN="+token, "UI_SESSIONS="+string(encodedIDs))
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		t.Fatalf("real UI counter capture failed: %v; stderr=%s", err, stderr.String())
	}
	var result []counterSnapshot
	if err := json.Unmarshal(bytes.TrimSpace(output), &result); err != nil {
		t.Fatalf("decode real UI counters: %v; output=%s stderr=%s", err, output, stderr.String())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].SessionID < result[j].SessionID })
	return result
}

func (e *clusterEnv) IngestQueueCapacity(t *testing.T) int {
	t.Helper()
	output := e.Kubectl(t, nil, "-n", "kubecap", "get", "deployment/kubecap-server", "-o", "json")
	var deployment struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name string `json:"name"`
						Env  []struct {
							Name  string `json:"name"`
							Value string `json:"value"`
						} `json:"env"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(output, &deployment); err != nil {
		t.Fatal(err)
	}
	for _, container := range deployment.Spec.Template.Spec.Containers {
		if container.Name != "server" {
			continue
		}
		for _, variable := range container.Env {
			if variable.Name == "INGEST_QUEUE_SIZE" {
				value, err := strconv.Atoi(variable.Value)
				if err != nil || value <= 0 {
					t.Fatalf("invalid actual INGEST_QUEUE_SIZE=%q", variable.Value)
				}
				return value
			}
		}
	}
	return 10000
}

func kernelMatrixDocument(t *testing.T) string {
	t.Helper()
	_, filename, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(filename), "..", "..")
	data, err := os.ReadFile(filepath.Join(root, "tests", "e2e", "kernel-matrix.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestKernelMatrixKindProcedureSelectsExistingCaptureTests(t *testing.T) {
	document := kernelMatrixDocument(t)
	if strings.Contains(document, "TestForcedEBPFAndLibpcapCapture") {
		t.Fatal("kernel matrix selects a nonexistent combined capture test")
	}
	selection := "-run 'TestEBPFCapturesHTTPDNSTCPAndUDP|TestForcedLibpcapCapture'"
	if !strings.Contains(document, selection) {
		t.Fatalf("kernel matrix does not select the existing forced-eBPF/libpcap tests %s", selection)
	}
}

func TestKernelMatrixProcedureRejectsNoTestsToRun(t *testing.T) {
	document := kernelMatrixDocument(t)
	const opening = "```bash\n"
	start := strings.Index(document, opening)
	if start < 0 {
		t.Fatal("kernel matrix has no bash procedure")
	}
	procedure := document[start+len(opening):]
	end := strings.Index(procedure, "```")
	if end < 0 {
		t.Fatal("kernel matrix bash procedure is not terminated")
	}
	procedure = procedure[:end]
	artifacts := t.TempDir()
	procedurePath := filepath.Join(artifacts, "procedure.sh")
	if err := os.WriteFile(procedurePath, []byte(procedure), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(artifacts, "bin")
	if err := os.Mkdir(fakeBin, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeGo := "#!/bin/sh\nprintf 'testing: warning: no tests to run\\nPASS\\nok example [no tests to run]\\n'\n"
	if err := os.WriteFile(filepath.Join(fakeBin, "go"), []byte(fakeGo), 0o700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("bash", procedurePath)
	command.Dir = artifacts
	command.Env = append(os.Environ(), "PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	output, err := command.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "kernel-matrix command ran no tests") {
		t.Fatalf("successful no-op selection was not rejected: error=%v output=%s", err, output)
	}
}

func TestPerformanceWrapperDispositionRequiresEligibleAcceptanceAndOverload(t *testing.T) {
	_, filename, _, _ := runtime.Caller(0)
	script := filepath.Join(filepath.Dir(filename), "run.sh")
	for _, test := range []struct {
		name       string
		acceptance string
		overload   string
		want       string
	}{
		{name: "smoke", want: "NOT VERIFIED"},
		{name: "failed acceptance", acceptance: `{"acceptancePass":false}`, overload: `{"overloadEligible":true,"overloadPass":true}`, want: "NOT VERIFIED"},
		{name: "failed overload", acceptance: `{"acceptancePass":true}`, overload: `{"overloadEligible":true,"overloadPass":false}`, want: "NOT VERIFIED"},
		{name: "nondefault but otherwise passing overload", acceptance: `{"acceptancePass":true}`, overload: `{"overloadEligible":false,"overloadPass":true,"requestedOverloadDuration":"20s","requestedOverloadPPS":50000}`, want: "NOT VERIFIED"},
		{name: "eligible pass", acceptance: `{"acceptancePass":true}`, overload: `{"overloadEligible":true,"overloadPass":true,"requestedOverloadDuration":"1m30s","requestedOverloadPPS":50000}`, want: "PASS"},
	} {
		t.Run(test.name, func(t *testing.T) {
			artifacts := t.TempDir()
			if test.acceptance != "" {
				if err := os.WriteFile(filepath.Join(artifacts, "performance-acceptance.json"), []byte(test.acceptance), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if test.overload != "" {
				if err := os.WriteFile(filepath.Join(artifacts, "performance-overload.json"), []byte(test.overload), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			command := exec.Command("bash", script, "--performance-disposition")
			command.Env = append(os.Environ(), "KUBECAP_E2E_PERFORMANCE=1", "KUBECAP_E2E_ARTIFACTS="+artifacts)
			output, err := command.CombinedOutput()
			if err != nil || strings.TrimSpace(string(output)) != test.want {
				t.Fatalf("disposition=%q error=%v, want %q", output, err, test.want)
			}
		})
	}
}
