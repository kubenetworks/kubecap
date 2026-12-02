//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
	performanceServerRSSLimit          = uint64(2 << 30)
	defaultPerformanceOverloadDuration = 90 * time.Second
	defaultPerformanceOverloadPPS      = 50000
)

func TestLiveLatencyClockDomainProbe(t *testing.T) {
	env := requireCluster(t)
	sessions := env.StartPerformanceTraffic(t, "clock-domain-probe", 2, 100, false)
	expected := env.PolicyCounters(t, "shop", "clock-domain-probe")
	recorder := env.StartLiveRecorder(t, sessions, 60*time.Second)
	defer recorder.Close()
	recorder.Start(t)
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	statistics := recorder.Statistics(t)
	data, err := json.MarshalIndent(statistics, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.artifacts, "clock-domain-probe.json"), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("in-VM probe domain=%s samples=%d futureDated=%d p95=%s min=%s max=%s meanBytes=%.1f readErrors=%d", statistics.ClockDomain, statistics.Samples, statistics.FutureDated, time.Duration(statistics.P95Ns), time.Duration(statistics.MinNs), time.Duration(statistics.MaxNs), statistics.MeanPacketBytes, statistics.ReadErrors)
	if statistics.ClockDomain != "kind-linux-vm" {
		t.Fatalf("live recorder clock domain=%q, want kind-linux-vm", statistics.ClockDomain)
	}
	if statistics.ReadErrors != 0 {
		t.Fatalf("live recorder WebSocket read errors=%d", statistics.ReadErrors)
	}
	if err := validateLiveWindow(statistics, expected, 60*time.Second); err != nil {
		t.Fatal(err)
	}
	if statistics.FutureDated != 0 {
		t.Fatalf("capture timestamp later than receipt for %d samples out of %d", statistics.FutureDated, statistics.Samples)
	}
	if statistics.Gaps != 0 {
		t.Fatalf("live recorder observed %d WebSocket gaps", statistics.Gaps)
	}
}

func TestPerformanceAcceptance(t *testing.T) {
	env := requirePerformanceCluster(t)
	duration := durationEnvironment(t, "KUBECAP_E2E_PERF_DURATION", 30*time.Minute)
	warmup := durationEnvironment(t, "KUBECAP_E2E_PERF_WARMUP", 2*time.Minute)
	pps := intEnvironment(t, "KUBECAP_E2E_PERF_PPS", 5000)
	acceptanceEligible := duration == 30*time.Minute && warmup >= 2*time.Minute && pps == 5000
	sessions := env.StartPerformanceTraffic(t, "performance-acceptance", 10, pps/2, false)
	if len(sessions) != 10 {
		t.Fatalf("Session count=%d, want 10", len(sessions))
	}
	expected := env.PolicyCounters(t, "shop", "performance-acceptance")
	metricsAddress := env.StartMetricsForward(t)
	recorder := env.StartLiveRecorder(t, sessions, duration)
	defer recorder.Close()

	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	t.Logf("performance warmup=%s requestedMeasurement=%s targetCapturedPPS=%d", warmup, duration, pps)
	time.Sleep(warmup)
	warmupCounters := env.PolicyCounters(t, "shop", "performance-acceptance")
	warmupErr := stableSessionCounters(expected, warmupCounters)

	// A settled warmup boundary aligns independent counters without deleting or
	// resetting them. Recording starts before traffic resumes, so no new packet
	// can fall between the baseline and the shared collection start.
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=0")
	startBoundary := env.SettledBoundary(t, "performance-acceptance", expected, metricsAddress, "acceptance-start")
	collectionStart := time.Now()
	recorder.Start(t)
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	remaining := duration - time.Since(collectionStart)
	if remaining <= 0 {
		t.Fatalf("shared collection start consumed the requested %s interval", duration)
	}
	// Quiesce the offer just before the recorder endpoint so the settled persisted
	// delta and live samples describe exactly the same packet interval.
	quiescence := minDuration(3*time.Second, remaining/20)
	samples := env.SamplePerformance(t, remaining-quiescence, minDuration(30*time.Second, maxDuration(time.Second, duration/20)), expected, "performance-acceptance", metricsAddress)
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=0")
	env.Kubectl(t, nil, "-n", "shop", "wait", "--for=delete", "pods", "-l", "app=performance-traffic", "--timeout=60s")
	statistics := recorder.Statistics(t)
	endBoundary := env.SettledBoundary(t, "performance-acceptance", expected, metricsAddress, "acceptance-end")
	actualDuration := time.Duration(statistics.CollectionDurationNs)

	maxRSS, monotonic := memoryStatistics(samples.Memory)
	report := env.PerformanceReport(t, "performance-acceptance", acceptanceEligible, pps, actualDuration, samples.Memory)
	report.Warmup = warmup.String()
	report.WarmupCounters = warmupCounters
	report.StartEvidence = &startBoundary
	report.EndEvidence = &endBoundary
	report.StartCounters = startBoundary.Sessions
	report.EndCounters = endBoundary.Sessions
	report.LivePackets = statistics.Samples
	report.LiveP95Latency = time.Duration(statistics.P95Ns).String()
	report.MeanPacketBytes = statistics.MeanPacketBytes
	report.NegativeLatencySamples = statistics.FutureDated
	report.LiveClockDomain = statistics.ClockDomain
	report.LiveMinLatency = time.Duration(statistics.MinNs).String()
	report.LiveMaxLatency = time.Duration(statistics.MaxNs).String()
	report.LiveReadErrors = statistics.ReadErrors
	report.LiveGapEvents = statistics.Gaps
	report.LivePerSession = statistics.PerSession
	report.FutureDatedExamples = statistics.FutureDatedExamples
	report.CollectionStart = statistics.CollectionStart
	report.CollectionEnd = statistics.CollectionEnd
	report.ActualCollectionDuration = actualDuration.String()
	report.MaxServerRSSBytes = maxRSS
	report.PostWarmupMonotonicGrowth = monotonic
	report.TotalReportedDrops = counterDropDelta(startBoundary.Sessions, endBoundary.Sessions)
	report.InternalQueueDropsKnown = true
	report.InternalQueueDrops = metricDropDelta(startBoundary.Metrics, endBoundary.Metrics, "queue")
	report.PerComponentDrops = perComponentDropDeltas(startBoundary.Metrics, endBoundary.Metrics)
	report.APIDropsMatch = compareCounterViews("API", endBoundary.Sessions, endBoundary.API) == nil
	report.UICountersMatch = compareCounterViews("UI", endBoundary.Sessions, endBoundary.UI) == nil
	report.CounterEvidenceMatch = reconcileCounterEvidence(startBoundary.Sessions, endBoundary.Sessions, startBoundary.Metrics, endBoundary.Metrics) == nil
	report.TotalWebSocketGaps, report.WebSocketGapDeltas, _ = mapDeltaSum(startBoundary.Metrics.WebSocketGaps, endBoundary.Metrics.WebSocketGaps, "WebSocket gaps")
	report.ClickHouseAcceptedDelta = deltaOrZero(startBoundary.Metrics.ClickHouseAccepted, endBoundary.Metrics.ClickHouseAccepted)
	report.ClickHouseWriteCallsDelta = deltaOrZero(startBoundary.Metrics.WriteCalls, endBoundary.Metrics.WriteCalls)
	report.ClickHouseWriteAttemptsDelta = deltaOrZero(startBoundary.Metrics.WriteAttempts, endBoundary.Metrics.WriteAttempts)
	report.MaxObservedQueueDepth = maximumQueueDepth(expected, samples.Metrics, startBoundary.Metrics, endBoundary.Metrics)
	report.QueueCapacityPerSession = env.IngestQueueCapacity(t)
	report.SessionSamples = samples.Sessions
	report.MetricSamples = samples.Metrics

	if warmupErr != nil {
		report.Errors = append(report.Errors, "warmup: "+warmupErr.Error())
	}
	if err := stableSessionCounters(warmupCounters, startBoundary.Sessions); err != nil {
		report.Errors = append(report.Errors, "warmup/start: "+err.Error())
	}
	if err := stableSessionCounters(startBoundary.Sessions, endBoundary.Sessions); err != nil {
		report.Errors = append(report.Errors, "start/end: "+err.Error())
	}
	report.Errors = append(report.Errors, samples.Errors...)
	if err := validateLiveWindow(statistics, expected, duration); err != nil {
		report.Errors = append(report.Errors, err.Error())
	}
	if statistics.Samples == 0 {
		report.Errors = append(report.Errors, "no live packets were measured")
	}
	if p95 := time.Duration(statistics.P95Ns); p95 > 2*time.Second {
		report.Errors = append(report.Errors, fmt.Sprintf("live p95=%s, limit=2s", p95))
	}
	if statistics.FutureDated != 0 {
		report.Errors = append(report.Errors, fmt.Sprintf("capture timestamp later than live receipt samples=%d", statistics.FutureDated))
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
	if !report.APIDropsMatch || !report.UICountersMatch {
		report.Errors = append(report.Errors, "Session/API/UI counters differ at the settled end boundary")
	}
	if err := reconcileCounterEvidence(startBoundary.Sessions, endBoundary.Sessions, startBoundary.Metrics, endBoundary.Metrics); err != nil {
		report.Errors = append(report.Errors, "independent Agent/ingest/Session deltas: "+err.Error())
	}
	acceptedDelta, err := uint64Delta(startBoundary.Metrics.ClickHouseAccepted, endBoundary.Metrics.ClickHouseAccepted, "ClickHouse accepted")
	writtenDelta, writtenErr := uint64Delta(startBoundary.Metrics.IngestWritten, endBoundary.Metrics.IngestWritten, "ingest written")
	if err != nil || writtenErr != nil || acceptedDelta != writtenDelta {
		report.Errors = append(report.Errors, fmt.Sprintf("ClickHouse accepted packet delta=%d, ingest Written delta=%d (errors=%v/%v)", acceptedDelta, writtenDelta, err, writtenErr))
	}
	if gapErr := validateLiveGapEvidence(statistics, expected, startBoundary.Metrics, endBoundary.Metrics, writtenDelta); gapErr != nil {
		report.Errors = append(report.Errors, "live no-loss evidence: "+gapErr.Error())
	}
	offeredRate, rateErr := counterRate(startBoundary.Sessions, endBoundary.Sessions, actualDuration)
	report.ObservedOfferedPPS = offeredRate
	report.ObservedCapturedPPS = float64(deltaOrZero(startBoundary.Metrics.AgentReceived, endBoundary.Metrics.AgentReceived)) / actualDuration.Seconds()
	report.ObservedPersistedPPS = float64(writtenDelta) / actualDuration.Seconds()
	if rateErr != nil {
		report.Errors = append(report.Errors, rateErr.Error())
	} else if offeredRate < float64(pps)*0.8 || offeredRate > float64(pps)*1.2 {
		report.Errors = append(report.Errors, fmt.Sprintf("offered pps=%.1f, target captured=%d (+/-20%%)", offeredRate, pps))
	}
	if report.ObservedCapturedPPS < float64(pps)*0.8 || report.ObservedCapturedPPS > float64(pps)*1.2 {
		report.Errors = append(report.Errors, fmt.Sprintf("captured pps=%.1f, target=%d (+/-20%%)", report.ObservedCapturedPPS, pps))
	}
	if report.MeanPacketBytes < 900 || report.MeanPacketBytes > 1200 {
		report.Errors = append(report.Errors, fmt.Sprintf("mean packet size=%.1f bytes, target approximately 1KiB", report.MeanPacketBytes))
	}
	if len(report.MaxObservedQueueDepth) != len(expected) {
		report.Errors = append(report.Errors, fmt.Sprintf("queue occupancy covers %d Sessions, want %d", len(report.MaxObservedQueueDepth), len(expected)))
	}
	for session, depth := range report.MaxObservedQueueDepth {
		if depth < 0 || depth > report.QueueCapacityPerSession {
			report.Errors = append(report.Errors, fmt.Sprintf("Session %s queue occupancy=%d, configured capacity=%d", session, depth, report.QueueCapacityPerSession))
		}
	}
	if collectionStart.IsZero() || actualDuration < duration {
		report.Errors = append(report.Errors, fmt.Sprintf("actual collection interval=%s, requested=%s", actualDuration, duration))
	}

	report.Errors = append(report.Errors, validateNormalLoadDrops(report)...)
	outputName := setAcceptanceDisposition(&report)
	writePerformanceReport(t, env, outputName, report)
	for _, failure := range report.Errors {
		t.Error(failure)
	}
	if !acceptanceEligible {
		t.Log("NOT VERIFIED: smoke measurements are separated from performance acceptance")
	}
}

func TestPerformanceOverload(t *testing.T) {
	env := requirePerformanceCluster(t)
	t.Cleanup(func() {
		_, _ = env.kubectl(context.Background(), nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=1")
	})
	duration := durationEnvironment(t, "KUBECAP_E2E_PERF_OVERLOAD_DURATION", defaultPerformanceOverloadDuration)
	pps := intEnvironment(t, "KUBECAP_E2E_PERF_OVERLOAD_PPS", defaultPerformanceOverloadPPS)
	sessions := env.StartPerformanceTraffic(t, "performance-overload", 2, pps/2, true)
	if len(sessions) != 2 {
		t.Fatalf("overload Session count=%d, want 2", len(sessions))
	}
	expected := env.PolicyCounters(t, "shop", "performance-overload")
	metricsAddress := env.StartMetricsForward(t)
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	time.Sleep(2 * time.Second)
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=0")
	initialBoundary := env.SettledBoundary(t, "performance-overload", expected, metricsAddress, "overload-initial")
	queueCapacity := env.IngestQueueCapacity(t)
	interval := minDuration(10*time.Second, maxDuration(time.Second, duration/12))
	var memory []memorySample
	var metricSamples []metricSample
	var sessionSamples [][]counterSnapshot
	var generationMaximum uint64
	activeTraffic := time.Duration(0)
	initialStart := time.Now()

	sample := func() {
		memory = append(memory, memorySample{Elapsed: time.Since(initialStart).String(), RSSBytes: env.ServerRSSBytes(t)})
		metrics := env.Metrics(t, metricsAddress, "")
		metricSamples = append(metricSamples, metricSample{Elapsed: time.Since(initialStart).String(), Metrics: metrics})
		counters := env.PolicyCounters(t, "shop", "performance-overload")
		sessionSamples = append(sessionSamples, counters)
		if generation := totalGeneration(counters); generation > generationMaximum {
			generationMaximum = generation
		}
	}
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	env.Kubectl(t, nil, "-n", "shop", "rollout", "status", "deployment/performance-traffic", "--timeout=60s")
	activeStart := time.Now()
	runFor(duration/4, interval, sample)
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=0")
	activeTraffic += time.Since(activeStart)
	preOutage := env.SettledBoundary(t, "performance-overload", expected, metricsAddress, "overload-pre-outage")

	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	env.Kubectl(t, nil, "-n", "shop", "rollout", "status", "deployment/performance-traffic", "--timeout=60s")
	activeStart = time.Now()
	env.Kubectl(t, nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=0")
	env.Kubectl(t, nil, "-n", "kubecap", "wait", "--for=delete", "pod/kubecap-clickhouse-0", "--timeout=120s")
	outageDeadline := time.Now().Add(duration / 4)
	var duringOutage []counterSnapshot
	var outageMetrics metricEvidence
	for time.Now().Before(outageDeadline) {
		sample()
		duringOutage = env.PolicyCounters(t, "shop", "performance-overload")
		outageMetrics = env.Metrics(t, metricsAddress, "")
		if totalDrops(duringOutage) > totalDrops(preOutage.Sessions) && outageMetrics.WriteFailures > preOutage.Metrics.WriteFailures {
			break
		}
		time.Sleep(interval)
	}
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=0")
	activeTraffic += time.Since(activeStart)
	env.Kubectl(t, nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=1")
	env.Kubectl(t, nil, "-n", "kubecap", "rollout", "status", "statefulset/kubecap-clickhouse", "--timeout=300s")
	env.Kubectl(t, nil, "-n", "kubecap", "rollout", "status", "deployment/kubecap-server", "--timeout=300s")
	recoveredExpected := env.WaitOverloadRunning(t, expected)
	preRecovery := env.SettledBoundary(t, "performance-overload", recoveredExpected, metricsAddress, "overload-pre-recovery")

	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=1")
	env.Kubectl(t, nil, "-n", "shop", "rollout", "status", "deployment/performance-traffic", "--timeout=60s")
	activeStart = time.Now()
	runFor(maxDuration(10*time.Second, duration/4), interval, sample)
	env.Kubectl(t, nil, "-n", "shop", "scale", "deployment/performance-traffic", "--replicas=0")
	activeTraffic += time.Since(activeStart)
	endBoundary := env.SettledBoundary(t, "performance-overload", recoveredExpected, metricsAddress, "overload-end")
	client := env.Login(t, "viewpayload", env.baseURL)
	visiblePerSession := map[string]int{}
	minimumVisible := 0
	for _, session := range recoveredExpected {
		packets := client.PacketQueryGeneration(t, session.SessionID, "UDP", session.Generation)
		visiblePerSession[session.SessionID] = len(packets)
		if len(packets) > 0 {
			minimumVisible++
		}
	}

	maxRSS, monotonic := memoryStatistics(memory)
	report := env.PerformanceReport(t, "performance-overload", false, pps, activeTraffic, memory)
	report.StartEvidence = &initialBoundary
	report.EndEvidence = &endBoundary
	report.StartCounters = initialBoundary.Sessions
	report.EndCounters = endBoundary.Sessions
	report.PreOutageEvidence = &preOutage
	report.OutageCounters = duringOutage
	report.PreRecoveryEvidence = &preRecovery
	report.TotalReportedDrops = deltaOrZero(totalDrops(initialBoundary.Sessions), totalDrops(endBoundary.Sessions))
	report.OutageDropDelta = deltaOrZero(totalDrops(preOutage.Sessions), totalDrops(duringOutage))
	report.APIDropsMatch = compareCounterViews("API", endBoundary.Sessions, endBoundary.API) == nil
	report.UICountersMatch = compareCounterViews("UI", endBoundary.Sessions, endBoundary.UI) == nil
	report.CounterEvidenceMatch = reconcileCounterEvidenceAcrossReconnect(initialBoundary.Sessions, endBoundary.Sessions, initialBoundary.Metrics, endBoundary.Metrics) == nil
	report.MaxServerRSSBytes = maxRSS
	report.PostWarmupMonotonicGrowth = monotonic
	report.MaxObservedGeneration = generationMaximum
	report.QueueCapacityPerSession = queueCapacity
	report.MaxObservedQueueDepth = maximumQueueDepth(expected, metricSamples, initialBoundary.Metrics, preOutage.Metrics, outageMetrics, preRecovery.Metrics, endBoundary.Metrics)
	report.PerComponentDrops = perComponentDropDeltas(initialBoundary.Metrics, endBoundary.Metrics)
	report.TotalWebSocketGaps, report.WebSocketGapDeltas, _ = mapDeltaSum(initialBoundary.Metrics.WebSocketGaps, endBoundary.Metrics.WebSocketGaps, "WebSocket gaps")
	report.ClickHouseAcceptedDelta = deltaOrZero(initialBoundary.Metrics.ClickHouseAccepted, endBoundary.Metrics.ClickHouseAccepted)
	report.ClickHouseWriteCallsDelta = deltaOrZero(initialBoundary.Metrics.WriteCalls, endBoundary.Metrics.WriteCalls)
	report.ClickHouseWriteAttemptsDelta = deltaOrZero(initialBoundary.Metrics.WriteAttempts, endBoundary.Metrics.WriteAttempts)
	report.ClickHouseWriteFailuresDelta = deltaOrZero(initialBoundary.Metrics.WriteFailures, endBoundary.Metrics.WriteFailures)
	report.ClickHouseWriteRetries = deltaOrZero(report.ClickHouseWriteCallsDelta, report.ClickHouseWriteAttemptsDelta)
	report.OutageWriteFailuresDelta = deltaOrZero(preOutage.Metrics.WriteFailures, outageMetrics.WriteFailures)
	report.RecoveryVisibleSessions = visiblePerSession
	report.SessionSamples = sessionSamples
	report.MetricSamples = metricSamples
	if deltas, err := sessionDeltasAcrossReconnect(initialBoundary.Sessions, endBoundary.Sessions); err == nil {
		totals := sumCounterDeltas(deltas)
		report.ObservedOfferedPPS = float64(totals.Received) / activeTraffic.Seconds()
		report.ObservedCapturedPPS = float64(deltaOrZero(initialBoundary.Metrics.AgentReceived, endBoundary.Metrics.AgentReceived)) / activeTraffic.Seconds()
		report.ObservedPersistedPPS = float64(totals.Written) / activeTraffic.Seconds()
	} else {
		report.Errors = append(report.Errors, err.Error())
	}

	if report.TotalReportedDrops == 0 {
		report.Errors = append(report.Errors, "overload did not produce any measured drops")
	}
	if report.OutageDropDelta == 0 {
		report.Errors = append(report.Errors, "ClickHouse outage produced no new drop delta after the pre-outage baseline")
	}
	if err := validateOutageRecovery(preOutage.Sessions, preRecovery.Sessions, endBoundary.Sessions, minimumVisible); err != nil {
		report.Errors = append(report.Errors, "outage recovery: "+err.Error())
	}
	if !report.APIDropsMatch || !report.UICountersMatch {
		report.Errors = append(report.Errors, "overload Session/API/UI counters differ")
	}
	if err := reconcileCounterEvidenceAcrossReconnect(initialBoundary.Sessions, endBoundary.Sessions, initialBoundary.Metrics, endBoundary.Metrics); err != nil {
		report.Errors = append(report.Errors, "overload independent Agent/ingest/Session deltas: "+err.Error())
	}
	if maxRSS == 0 || maxRSS > performanceServerRSSLimit || monotonic {
		report.Errors = append(report.Errors, fmt.Sprintf("bounded queue evidence failed: maxRSS=%d monotonic=%t", maxRSS, monotonic))
	}
	if report.ObservedOfferedPPS < float64(pps)*0.8 || report.ObservedOfferedPPS > float64(pps)*1.2 {
		report.Errors = append(report.Errors, fmt.Sprintf("overload offered pps=%.1f, target=%d (+/-20%%)", report.ObservedOfferedPPS, pps))
	}
	if report.ObservedCapturedPPS <= 0 || report.ObservedCapturedPPS > report.ObservedOfferedPPS*1.01 {
		report.Errors = append(report.Errors, fmt.Sprintf("overload captured pps=%.1f, offered=%.1f", report.ObservedCapturedPPS, report.ObservedOfferedPPS))
	}
	if queueCapacity <= 0 || len(report.MaxObservedQueueDepth) < len(expected) {
		report.Errors = append(report.Errors, fmt.Sprintf("actual queue evidence capacity=%d occupiedSessions=%d", queueCapacity, len(report.MaxObservedQueueDepth)))
	}
	for session, depth := range report.MaxObservedQueueDepth {
		if depth < 0 || depth > queueCapacity {
			report.Errors = append(report.Errors, fmt.Sprintf("Session %s queue occupancy=%d exceeds actual capacity=%d", session, depth, queueCapacity))
		}
	}
	if report.OutageWriteFailuresDelta == 0 || report.ClickHouseWriteAttemptsDelta <= report.ClickHouseWriteCallsDelta {
		report.Errors = append(report.Errors, fmt.Sprintf("real storage retry evidence missing: outageFailedAttempts=%d calls=%d attempts=%d", report.OutageWriteFailuresDelta, report.ClickHouseWriteCallsDelta, report.ClickHouseWriteAttemptsDelta))
	}
	setOverloadDisposition(&report, duration, pps)
	writePerformanceReport(t, env, "performance-overload.json", report)
	for _, failure := range report.Errors {
		t.Error(failure)
	}
}

func runFor(duration, interval time.Duration, sample func()) {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	sample()
	for {
		select {
		case <-ticker.C:
			sample()
		case <-timer.C:
			sample()
			return
		}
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
	// The performance offer is UDP-only; exclude kubelet HTTP readiness probes
	// from both the measured rate and settled counter boundaries.
	policy.Spec.Filter.Protocols = []string{"udp"}
	e.ApplyPolicy(t, policy)
	oneWayValue := "0"
	workers := 16
	if oneWay {
		oneWayValue = "1"
		// Independent sockets/tickers must sustain the requested overload offer;
		// generator readiness alone does not prove that capacity.
		workers = 64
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
            - {name: WORKERS, value: %q}
          resources:
            requests: {cpu: 50m, memory: 16Mi}
`, oneWayValue, strconv.Itoa(generatorPPS), strconv.Itoa(workers))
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
			sort.Slice(result, func(i, j int) bool { return result[i].Status.SessionID < result[j].Status.SessionID })
			return result
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("policy %s did not produce %d Running Sessions", policyName, replicas)
	return nil
}

type latencyExample struct {
	SessionID        string    `json:"sessionID"`
	CaptureTimestamp time.Time `json:"captureTimestamp"`
	ReceiptTimestamp time.Time `json:"receiptTimestamp"`
	LatencyNs        int64     `json:"latencyNs"`
}

type liveSessionStatistics struct {
	Samples     int       `json:"samples"`
	Gaps        uint64    `json:"gapEvents"`
	FutureDated uint64    `json:"futureDated"`
	MinNs       int64     `json:"minNs"`
	MaxNs       int64     `json:"maxNs"`
	FirstSample time.Time `json:"firstSample"`
	LastSample  time.Time `json:"lastSample"`
}

type liveStatistics struct {
	ClockDomain          string                           `json:"clockDomain"`
	Sessions             int                              `json:"sessions"`
	Samples              int                              `json:"samples"`
	Gaps                 uint64                           `json:"gapEvents"`
	FutureDated          uint64                           `json:"futureDated"`
	MinNs                int64                            `json:"minNs"`
	P95Ns                int64                            `json:"p95Ns"`
	MaxNs                int64                            `json:"maxNs"`
	MeanPacketBytes      float64                          `json:"meanPacketBytes"`
	ReadErrors           uint64                           `json:"readErrors"`
	CollectionStart      time.Time                        `json:"collectionStart"`
	CollectionEnd        time.Time                        `json:"collectionEnd"`
	CollectionDurationNs int64                            `json:"collectionDurationNs"`
	PerSession           map[string]liveSessionStatistics `json:"perSession"`
	FutureDatedExamples  []latencyExample                 `json:"futureDatedExamples,omitempty"`
}

func validateLiveWindow(statistics liveStatistics, expected []counterSnapshot, requested time.Duration) error {
	actualDuration := time.Duration(statistics.CollectionDurationNs)
	if statistics.CollectionStart.IsZero() || actualDuration < requested {
		return fmt.Errorf("actual monotonic collection interval=%s does not cover requested %s (wall window %s -> %s)", actualDuration, requested, statistics.CollectionStart, statistics.CollectionEnd)
	}
	if statistics.Sessions != len(expected) || len(statistics.PerSession) != len(expected) {
		return fmt.Errorf("live recorder Sessions=%d per-Session coverage=%d, want %d", statistics.Sessions, len(statistics.PerSession), len(expected))
	}
	margin := minDuration(5*time.Second, requested/4)
	total := 0
	for _, session := range expected {
		coverage, exists := statistics.PerSession[session.SessionID]
		if !exists || coverage.Samples == 0 {
			return fmt.Errorf("Session %s has no live samples", session.SessionID)
		}
		total += coverage.Samples
		if coverage.FirstSample.Before(statistics.CollectionStart) || coverage.FirstSample.After(statistics.CollectionStart.Add(margin)) {
			return fmt.Errorf("Session %s first sample=%s is outside collection start %s + %s", session.SessionID, coverage.FirstSample, statistics.CollectionStart, margin)
		}
		if coverage.LastSample.Before(statistics.CollectionStart.Add(requested - margin)) {
			return fmt.Errorf("Session %s last sample=%s does not cover the full interval ending %s", session.SessionID, coverage.LastSample, statistics.CollectionStart.Add(requested))
		}
	}
	if total != statistics.Samples {
		return fmt.Errorf("per-Session sample sum=%d, aggregate=%d", total, statistics.Samples)
	}
	return nil
}

func validateLiveGapEvidence(statistics liveStatistics, expected []counterSnapshot, start, end metricEvidence, persisted uint64) error {
	total, deltas, err := mapDeltaSum(start.WebSocketGaps, end.WebSocketGaps, "WebSocket gaps")
	if err != nil {
		return err
	}
	for _, session := range expected {
		if _, ok := start.WebSocketGaps[session.SessionID]; !ok {
			return fmt.Errorf("Session %s has no start WebSocket gap baseline", session.SessionID)
		}
		if _, ok := end.WebSocketGaps[session.SessionID]; !ok {
			return fmt.Errorf("Session %s has no end WebSocket gap value", session.SessionID)
		}
		if got := statistics.PerSession[session.SessionID].Gaps; got != deltas[session.SessionID] {
			return fmt.Errorf("Session %s recorder gaps=%d, metric delta=%d", session.SessionID, got, deltas[session.SessionID])
		}
	}
	if statistics.Gaps != total {
		return fmt.Errorf("recorder gap events=%d, per-Session metric delta=%d", statistics.Gaps, total)
	}
	if total != 0 {
		return fmt.Errorf("WebSocket live-delivery gaps=%d", total)
	}
	if statistics.Samples < 0 || uint64(statistics.Samples) != persisted {
		return fmt.Errorf("live packet samples=%d, persisted packet delta=%d", statistics.Samples, persisted)
	}
	return nil
}

type liveRecorder struct {
	env          *clusterEnv
	podName      string
	controlURL   string
	closeForward func()
	duration     time.Duration
	started      bool
	closeOnce    sync.Once
}

// StartLiveRecorder opens every production WebSocket before exposing readiness.
// The caller explicitly starts collection after counter baselines are settled.
func (e *clusterEnv) StartLiveRecorder(t *testing.T, sessions []kubecapv1.CaptureSession, duration time.Duration) *liveRecorder {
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
      ports:
        - {name: control, containerPort: 18080}
      readinessProbe:
        httpGet: {path: /readyz, port: 18080}
        periodSeconds: 1
        timeoutSeconds: 1
        failureThreshold: 120
      env:
        - {name: LIVE_SERVER, value: "http://kubecap-server.kubecap.svc:8080"}
        - {name: LIVE_NAMESPACE, value: "shop"}
        - {name: LIVE_SESSIONS, value: %q}
        - {name: LIVE_DURATION, value: %q}
        - {name: LIVE_CONTROL, value: ":18080"}
        - {name: KUBECAP_TOKEN, value: %q}
      resources:
        requests: {cpu: 100m, memory: 64Mi}
`, name, strings.Join(ids, ","), duration.String(), token)
	e.Kubectl(t, []byte(manifest), "apply", "-f", "-")
	e.WaitReadyPod(t, "ingress-nginx", name)
	address, closeForward := startPortForward(t, e, "ingress-nginx", "pod/"+name, 18080)
	recorder := &liveRecorder{env: e, podName: name, controlURL: address, closeForward: closeForward, duration: duration}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	deadline := time.Now().Add(2 * time.Minute)
	var readinessErr error
	for time.Now().Before(deadline) {
		response, err := client.Get(address + "/readyz")
		readinessErr = err
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return recorder
			}
			readinessErr = fmt.Errorf("readyz returned %s", response.Status)
		}
		time.Sleep(500 * time.Millisecond)
	}
	recorder.Close()
	t.Fatalf("in-VM recorder %s did not become ready with all WebSockets subscribed at %s: %v", name, address, readinessErr)
	return nil
}

func (r *liveRecorder) Start(t *testing.T) {
	t.Helper()
	if r.started {
		t.Fatal("live recorder was already started")
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Post(r.controlURL+"/start", "application/json", nil)
	if err != nil {
		t.Fatalf("start synchronized live collection: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		t.Fatalf("start live collection returned %d: %s", response.StatusCode, body)
	}
	r.started = true
}

func (r *liveRecorder) Close() {
	r.closeOnce.Do(func() {
		if r.closeForward != nil {
			r.closeForward()
		}
		_, _ = r.env.kubectl(context.Background(), nil, "-n", "ingress-nginx", "delete", "pod", r.podName, "--ignore-not-found", "--wait=false")
	})
}

func (r *liveRecorder) Statistics(t *testing.T) liveStatistics {
	t.Helper()
	if !r.started {
		t.Fatal("live recorder statistics requested before shared start")
	}
	deadline := time.Now().Add(r.duration + 2*time.Minute)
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
			if pod.Status.Phase != corev1.PodSucceeded {
				t.Fatalf("in-VM live recorder failed: %s", logs)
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

type metricSample struct {
	Elapsed string         `json:"elapsed"`
	Metrics metricEvidence `json:"metrics"`
}

type performanceSamples struct {
	Memory   []memorySample
	Metrics  []metricSample
	Sessions [][]counterSnapshot
	Errors   []string
}

func (e *clusterEnv) SamplePerformance(t *testing.T, duration, interval time.Duration, expected []counterSnapshot, policy, metricsAddress string) performanceSamples {
	t.Helper()
	var result performanceSamples
	start := time.Now()
	read := func() {
		elapsed := time.Since(start).String()
		result.Memory = append(result.Memory, memorySample{Elapsed: elapsed, RSSBytes: e.ServerRSSBytes(t)})
		metrics := e.Metrics(t, metricsAddress, "")
		result.Metrics = append(result.Metrics, metricSample{Elapsed: elapsed, Metrics: metrics})
		counters := e.PolicyCounters(t, "shop", policy)
		result.Sessions = append(result.Sessions, counters)
		if err := stableSessionCounters(expected, counters); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("during measurement at %s: %v", elapsed, err))
		}
	}
	read()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	timer := time.NewTimer(duration)
	defer timer.Stop()
	for {
		select {
		case <-ticker.C:
			read()
		case <-timer.C:
			read()
			return result
		}
	}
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

func (e *clusterEnv) WaitOverloadRunning(t *testing.T, identities []counterSnapshot) []counterSnapshot {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		current := e.PolicyCounters(t, "shop", "performance-overload")
		if sameSessionIDs(identities, current) {
			allRunning := true
			for _, session := range current {
				if session.Phase != "Running" {
					allRunning = false
				}
			}
			if allRunning {
				return current
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatal("overload Sessions did not return to Running with the same IDs after ClickHouse recovery")
	return nil
}

func sameSessionIDs(expected, actual []counterSnapshot) bool {
	left, leftErr := snapshotsByID(expected)
	right, rightErr := snapshotsByID(actual)
	if leftErr != nil || rightErr != nil || len(left) != len(right) {
		return false
	}
	for id, before := range left {
		after, exists := right[id]
		if !exists || before.PodUID != after.PodUID {
			return false
		}
	}
	return true
}

func sessionDeltasAcrossReconnect(start, end []counterSnapshot) (map[string]counterTotals, error) {
	if !sameSessionIDs(start, end) {
		return nil, fmt.Errorf("Session IDs/Pod UIDs changed")
	}
	starts, _ := snapshotsByID(start)
	result := map[string]counterTotals{}
	for _, after := range end {
		before := starts[after.SessionID]
		if after.Received < before.Received || after.Written < before.Written || after.Dropped < before.Dropped {
			return nil, fmt.Errorf("Session %s counters regressed", after.SessionID)
		}
		result[after.SessionID] = counterTotals{Received: after.Received - before.Received, Written: after.Written - before.Written, Dropped: after.Dropped - before.Dropped}
	}
	return result, nil
}

func deltaOrZero(start, end uint64) uint64 {
	if end < start {
		return 0
	}
	return end - start
}

func metricDropDelta(start, end metricEvidence, component string) uint64 {
	agent, agentDeltas, _ := mapDeltaSum(start.AgentDropped, end.AgentDropped, "agent")
	ingest, ingestDeltas, _ := mapDeltaSum(start.IngestDropped, end.IngestDropped, "ingest")
	if component == "agent" {
		return agent
	}
	if component == "ingest" {
		return ingest
	}
	if component == "queue" {
		return agentDeltas["queue"] + ingestDeltas["queue"]
	}
	return agent + ingest
}

func perComponentDropDeltas(start, end metricEvidence) map[string]uint64 {
	_, agent, _ := mapDeltaSum(start.AgentDropped, end.AgentDropped, "agent")
	_, ingest, _ := mapDeltaSum(start.IngestDropped, end.IngestDropped, "ingest")
	result := map[string]uint64{}
	for reason, value := range agent {
		result["agent."+reason] = value
	}
	for reason, value := range ingest {
		result["ingest."+reason] = value
	}
	return result
}

func maximumQueueDepth(expected []counterSnapshot, samples []metricSample, boundaries ...metricEvidence) map[string]int {
	result := map[string]int{}
	for _, sample := range samples {
		for session, depth := range sample.Metrics.QueueDepth {
			if _, exists := result[session]; !exists || depth > result[session] {
				result[session] = depth
			}
		}
	}
	for _, boundary := range boundaries {
		for session, depth := range boundary.QueueDepth {
			if _, exists := result[session]; !exists || depth > result[session] {
				result[session] = depth
			}
		}
	}
	filtered := map[string]int{}
	for _, session := range expected {
		if depth, exists := result[session.SessionID]; exists {
			filtered[session.SessionID] = depth
		}
	}
	return filtered
}

type performanceReport struct {
	Scenario                     string                           `json:"scenario"`
	VerificationStatus           string                           `json:"verificationStatus"`
	AcceptanceEligible           bool                             `json:"acceptanceEligible"`
	AcceptancePass               bool                             `json:"acceptancePass"`
	OverloadEligible             bool                             `json:"overloadEligible"`
	OverloadPass                 bool                             `json:"overloadPass"`
	RequestedOverloadDuration    string                           `json:"requestedOverloadDuration,omitempty"`
	RequestedOverloadPPS         int                              `json:"requestedOverloadPPS,omitempty"`
	TargetCapturedPPS            int                              `json:"targetCapturedPPS"`
	ObservedOfferedPPS           float64                          `json:"observedOfferedPPS"`
	ObservedCapturedPPS          float64                          `json:"observedCapturedPPS"`
	ObservedPersistedPPS         float64                          `json:"observedPersistedPPS"`
	Duration                     string                           `json:"duration"`
	Warmup                       string                           `json:"warmup,omitempty"`
	Architecture                 string                           `json:"architecture"`
	Kernel                       string                           `json:"kernel"`
	BTF                          string                           `json:"btf"`
	CNI                          string                           `json:"cni"`
	ClickHouse                   string                           `json:"clickhouse"`
	Nodes                        json.RawMessage                  `json:"nodes"`
	LivePackets                  int                              `json:"livePackets"`
	LiveP95Latency               string                           `json:"liveP95Latency"`
	MeanPacketBytes              float64                          `json:"meanPacketBytes"`
	NegativeLatencySamples       uint64                           `json:"futureDatedCaptureTimestampSamples"`
	LiveGapEvents                uint64                           `json:"liveGapEvents"`
	WebSocketGapDeltas           map[string]uint64                `json:"webSocketGapDeltas"`
	TotalWebSocketGaps           uint64                           `json:"totalWebSocketGaps"`
	LiveClockDomain              string                           `json:"liveClockDomain"`
	LiveMinLatency               string                           `json:"liveMinLatency"`
	LiveMaxLatency               string                           `json:"liveMaxLatency"`
	LiveReadErrors               uint64                           `json:"liveReadErrors"`
	LivePerSession               map[string]liveSessionStatistics `json:"livePerSession"`
	FutureDatedExamples          []latencyExample                 `json:"futureDatedExamples,omitempty"`
	CollectionStart              time.Time                        `json:"collectionStart"`
	CollectionEnd                time.Time                        `json:"collectionEnd"`
	ActualCollectionDuration     string                           `json:"actualCollectionDuration"`
	MaxServerRSSBytes            uint64                           `json:"maxServerRSSBytes"`
	PostWarmupMonotonicGrowth    bool                             `json:"postWarmupMonotonicGrowth"`
	MemorySamples                []memorySample                   `json:"memorySamples"`
	WarmupCounters               []counterSnapshot                `json:"warmupCounters,omitempty"`
	StartCounters                []counterSnapshot                `json:"startCounters,omitempty"`
	EndCounters                  []counterSnapshot                `json:"endCounters"`
	StartEvidence                *evidenceBoundary                `json:"startEvidence,omitempty"`
	EndEvidence                  *evidenceBoundary                `json:"endEvidence,omitempty"`
	PreOutageEvidence            *evidenceBoundary                `json:"preOutageEvidence,omitempty"`
	PreRecoveryEvidence          *evidenceBoundary                `json:"preRecoveryEvidence,omitempty"`
	OutageCounters               []counterSnapshot                `json:"outageCounters,omitempty"`
	OutageDropDelta              uint64                           `json:"outageDropDelta,omitempty"`
	TotalReportedDrops           uint64                           `json:"totalReportedDrops"`
	InternalQueueDropsKnown      bool                             `json:"internalQueueDropsKnown"`
	InternalQueueDrops           uint64                           `json:"internalQueueDrops"`
	DropCounterScope             string                           `json:"dropCounterScope"`
	PerComponentDrops            map[string]uint64                `json:"perComponentDrops"`
	APIDropsMatch                bool                             `json:"apiDropsMatch"`
	UICountersMatch              bool                             `json:"uiCountersMatch"`
	CounterEvidenceMatch         bool                             `json:"independentCounterDeltasMatch"`
	QueueCapacityPerSession      int                              `json:"queueCapacityPerSession,omitempty"`
	MaxObservedQueueDepth        map[string]int                   `json:"maxObservedQueueDepth,omitempty"`
	MaxObservedGeneration        uint64                           `json:"maxObservedGeneration,omitempty"`
	ClickHouseAcceptedDelta      uint64                           `json:"clickHouseAcceptedDelta"`
	ClickHouseWriteCallsDelta    uint64                           `json:"clickHouseWriteCallsDelta"`
	ClickHouseWriteAttemptsDelta uint64                           `json:"clickHouseWriteAttemptsDelta"`
	ClickHouseWriteFailuresDelta uint64                           `json:"clickHouseWriteFailuresDelta"`
	ClickHouseWriteRetries       uint64                           `json:"clickHouseWriteRetries"`
	OutageWriteFailuresDelta     uint64                           `json:"outageWriteFailuresDelta,omitempty"`
	RecoveryVisibleSessions      map[string]int                   `json:"recoveryVisibleSessions,omitempty"`
	SessionSamples               [][]counterSnapshot              `json:"sessionSamples,omitempty"`
	MetricSamples                []metricSample                   `json:"metricSamples,omitempty"`
	Errors                       []string                         `json:"errors"`
}

func validateNormalLoadDrops(report performanceReport) []string {
	var failures []string
	if !report.InternalQueueDropsKnown {
		failures = append(failures, "normal-load internal queue drops are unknown")
	}
	if report.InternalQueueDrops != 0 {
		failures = append(failures, fmt.Sprintf("normal-load internal queue drops=%d, want 0", report.InternalQueueDrops))
	}
	return failures
}

func setAcceptanceDisposition(report *performanceReport) string {
	outputName, status := performanceDisposition(report.AcceptanceEligible, report.Errors)
	report.Scenario = strings.TrimSuffix(outputName, ".json")
	report.VerificationStatus = status
	report.AcceptancePass = report.AcceptanceEligible && len(report.Errors) == 0
	return outputName
}

func setOverloadDisposition(report *performanceReport, requestedDuration time.Duration, requestedPPS int) {
	report.RequestedOverloadDuration = requestedDuration.String()
	report.RequestedOverloadPPS = requestedPPS
	report.OverloadEligible = requestedDuration == defaultPerformanceOverloadDuration && requestedPPS == defaultPerformanceOverloadPPS
	report.OverloadPass = report.OverloadEligible && len(report.Errors) == 0
	switch {
	case !report.OverloadEligible:
		report.VerificationStatus = "NOT VERIFIED"
	case report.OverloadPass:
		report.VerificationStatus = "PASS"
	default:
		report.VerificationStatus = "FAIL"
	}
}

func performanceDisposition(eligible bool, failures []string) (string, string) {
	if !eligible {
		return "performance-smoke.json", "NOT VERIFIED"
	}
	if len(failures) != 0 {
		return "performance-acceptance.json", "FAIL"
	}
	return "performance-acceptance.json", "PASS"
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
	return performanceReport{Scenario: scenario, VerificationStatus: "NOT VERIFIED", AcceptanceEligible: eligible, TargetCapturedPPS: pps, Duration: duration.String(), Architecture: runtime.GOARCH, Kernel: kernel, BTF: strings.TrimSpace(btf), CNI: "kindnet", ClickHouse: clickhouse, Nodes: json.RawMessage(nodes), MemorySamples: memory, DropCounterScope: "Independent Agent RPC packets/drop deltas, ingest received/Written/drop deltas, per-Session queue occupancy, real ClickHouse calls/attempts, Session/API/UI deltas at settled boundaries", Errors: []string{}}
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

func TestStableSessionCountersRequireSameRunningGeneration(t *testing.T) {
	baseline := []counterSnapshot{{SessionID: "a", PodUID: "pod-a", Generation: 3, Phase: "Running"}}
	if err := stableSessionCounters(baseline, baseline); err != nil {
		t.Fatalf("unchanged Running Session rejected: %v", err)
	}
	for name, changed := range map[string][]counterSnapshot{
		"identity":   {{SessionID: "b", PodUID: "pod-a", Generation: 3, Phase: "Running"}},
		"generation": {{SessionID: "a", PodUID: "pod-a", Generation: 4, Phase: "Running"}},
		"phase":      {{SessionID: "a", PodUID: "pod-a", Generation: 3, Phase: "Failed", Dropped: 7}},
		"missing":    {},
	} {
		t.Run(name, func(t *testing.T) {
			if err := stableSessionCounters(baseline, changed); err == nil {
				t.Fatal("unstable Session evidence was accepted")
			}
		})
	}
}

func TestIndependentCounterDeltasReconcileAcrossComponents(t *testing.T) {
	start := []counterSnapshot{{SessionID: "a", Generation: 1, Phase: "Running", Received: 100, Written: 80, Dropped: 20}}
	end := []counterSnapshot{{SessionID: "a", Generation: 1, Phase: "Running", Received: 250, Written: 200, Dropped: 50}}
	startMetrics := metricEvidence{AgentReceived: 90, AgentDropped: map[string]uint64{"rate": 10}, IngestReceived: 90, IngestWritten: 80, IngestDropped: map[string]uint64{"write": 10}, ClickHouseAccepted: 80}
	endMetrics := metricEvidence{AgentReceived: 220, AgentDropped: map[string]uint64{"rate": 30}, IngestReceived: 220, IngestWritten: 200, IngestDropped: map[string]uint64{"write": 20}, ClickHouseAccepted: 200}
	if err := reconcileCounterEvidence(start, end, startMetrics, endMetrics); err != nil {
		t.Fatalf("consistent independent deltas rejected: %v", err)
	}
	endMetrics.IngestWritten--
	if err := reconcileCounterEvidence(start, end, startMetrics, endMetrics); err == nil {
		t.Fatal("ingestion/Session Written mismatch was accepted")
	}
	end[0].Generation = 2
	endMetrics.IngestWritten++
	if err := reconcileCounterEvidenceAcrossReconnect(start, end, startMetrics, endMetrics); err != nil {
		t.Fatalf("consistent deltas across a real capture reconnect rejected: %v", err)
	}
}

func TestNormalLoadAcceptanceRequiresZeroInternalQueueDrops(t *testing.T) {
	start := []counterSnapshot{{SessionID: "a", Generation: 1, Phase: "Running", Received: 100, Written: 100}}
	end := []counterSnapshot{{SessionID: "a", Generation: 1, Phase: "Running", Received: 101, Written: 100, Dropped: 1}}
	startMetrics := metricEvidence{AgentReceived: 100, AgentDropped: map[string]uint64{"queue": 0}, IngestReceived: 100, IngestWritten: 100, IngestDropped: map[string]uint64{"queue": 0}}
	endMetrics := metricEvidence{AgentReceived: 101, AgentDropped: map[string]uint64{"queue": 0}, IngestReceived: 101, IngestWritten: 100, IngestDropped: map[string]uint64{"queue": 1}}
	if err := reconcileCounterEvidence(start, end, startMetrics, endMetrics); err != nil {
		t.Fatalf("fixture must be fully reconciled: %v", err)
	}
	report := performanceReport{
		AcceptanceEligible:      true,
		TotalReportedDrops:      counterDropDelta(start, end),
		InternalQueueDropsKnown: true,
		InternalQueueDrops:      metricDropDelta(startMetrics, endMetrics, "queue"),
		CounterEvidenceMatch:    true,
	}
	report.Errors = validateNormalLoadDrops(report)
	if outputName := setAcceptanceDisposition(&report); outputName != "performance-acceptance.json" || report.VerificationStatus != "FAIL" || report.AcceptancePass {
		t.Fatalf("reconciled queue drop was accepted: output=%q status=%q pass=%t errors=%v", outputName, report.VerificationStatus, report.AcceptancePass, report.Errors)
	}

	nonQueueLoss := performanceReport{AcceptanceEligible: true, TotalReportedDrops: 1, InternalQueueDropsKnown: true}
	if failures := validateNormalLoadDrops(nonQueueLoss); len(failures) != 0 {
		t.Fatalf("accurately reconciled non-queue loss must remain visible without inventing a zero-total requirement: %v", failures)
	}
	nonQueueLoss.InternalQueueDropsKnown = false
	if failures := validateNormalLoadDrops(nonQueueLoss); len(failures) == 0 {
		t.Fatal("unknown internal queue drops were accepted")
	}
}

func TestPerformanceOverloadDispositionRequiresDefaults(t *testing.T) {
	for _, test := range []struct {
		name         string
		duration     time.Duration
		pps          int
		failures     []string
		wantEligible bool
		wantPass     bool
		wantStatus   string
	}{
		{name: "default passing", duration: 90 * time.Second, pps: 50000, wantEligible: true, wantPass: true, wantStatus: "PASS"},
		{name: "default failure", duration: 90 * time.Second, pps: 50000, failures: []string{"recovery failed"}, wantEligible: true, wantStatus: "FAIL"},
		{name: "shortened but otherwise passing", duration: 20 * time.Second, pps: 50000, wantStatus: "NOT VERIFIED"},
		{name: "reduced rate but otherwise passing", duration: 90 * time.Second, pps: 5000, wantStatus: "NOT VERIFIED"},
	} {
		t.Run(test.name, func(t *testing.T) {
			report := performanceReport{Errors: test.failures}
			setOverloadDisposition(&report, test.duration, test.pps)
			if report.RequestedOverloadDuration != test.duration.String() || report.RequestedOverloadPPS != test.pps {
				t.Fatalf("requested overload evidence=%q/%d, want %q/%d", report.RequestedOverloadDuration, report.RequestedOverloadPPS, test.duration, test.pps)
			}
			if report.OverloadEligible != test.wantEligible || report.OverloadPass != test.wantPass || report.VerificationStatus != test.wantStatus {
				t.Fatalf("overload disposition eligible/pass/status=%t/%t/%q, want %t/%t/%q", report.OverloadEligible, report.OverloadPass, report.VerificationStatus, test.wantEligible, test.wantPass, test.wantStatus)
			}
		})
	}
}

func TestLiveWindowRequiresFullIntervalAndEverySession(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	statistics := liveStatistics{
		Sessions: 2, Samples: 20, CollectionStart: start, CollectionEnd: start.Add(time.Minute), CollectionDurationNs: time.Minute.Nanoseconds(),
		PerSession: map[string]liveSessionStatistics{
			"a": {Samples: 10, FirstSample: start.Add(time.Second), LastSample: start.Add(59 * time.Second)},
			"b": {Samples: 10, FirstSample: start.Add(time.Second), LastSample: start.Add(59 * time.Second)},
		},
	}
	expected := []counterSnapshot{{SessionID: "a"}, {SessionID: "b"}}
	if err := validateLiveWindow(statistics, expected, time.Minute); err != nil {
		t.Fatalf("complete live window rejected: %v", err)
	}
	statistics.CollectionDurationNs = (59 * time.Second).Nanoseconds()
	if err := validateLiveWindow(statistics, expected, time.Minute); err == nil {
		t.Fatal("short monotonic collection interval was accepted")
	}
	statistics.CollectionDurationNs = time.Minute.Nanoseconds()
	statistics.CollectionEnd = start.Add(59 * time.Second)
	if err := validateLiveWindow(statistics, expected, time.Minute); err != nil {
		t.Fatalf("full monotonic interval was rejected after a backward realtime adjustment: %v", err)
	}
	delete(statistics.PerSession, "b")
	if err := validateLiveWindow(statistics, expected, time.Minute); err == nil {
		t.Fatal("missing per-Session samples were accepted")
	}
}

func TestMaximumQueueDepthRetainsZeroAndObservedOccupancy(t *testing.T) {
	samples := []metricSample{{Metrics: metricEvidence{QueueDepth: map[string]int{"empty": 0, "busy": 7}}}}
	depth := maximumQueueDepth([]counterSnapshot{{SessionID: "empty"}, {SessionID: "busy"}}, samples, metricEvidence{QueueDepth: map[string]int{"empty": 0, "busy": 2, "historical": 99}})
	if len(depth) != 2 || depth["empty"] != 0 || depth["busy"] != 7 {
		t.Fatalf("queue occupancy=%v; zero-valued and maximum samples must be retained", depth)
	}
}

func TestSmokeAndAcceptanceOutputsAreSeparate(t *testing.T) {
	if name, status := performanceDisposition(false, nil); name != "performance-smoke.json" || status != "NOT VERIFIED" {
		t.Fatalf("smoke disposition=%q %q", name, status)
	}
	if name, status := performanceDisposition(true, nil); name != "performance-acceptance.json" || status != "PASS" {
		t.Fatalf("acceptance disposition=%q %q", name, status)
	}
	if _, status := performanceDisposition(true, []string{"failed"}); status != "FAIL" {
		t.Fatalf("failed acceptance status=%q", status)
	}
}

func TestLiveAcceptanceRequiresZeroGapsAndEveryPersistedPacket(t *testing.T) {
	expected := []counterSnapshot{{SessionID: "a"}}
	start := metricEvidence{WebSocketGaps: map[string]uint64{"a": 10}}
	end := metricEvidence{WebSocketGaps: map[string]uint64{"a": 10}}
	statistics := liveStatistics{Samples: 100, Gaps: 0}
	if err := validateLiveGapEvidence(statistics, expected, start, end, 100); err != nil {
		t.Fatalf("zero-gap complete live evidence rejected: %v", err)
	}
	end.WebSocketGaps["a"] = 11
	statistics.Gaps = 1
	if err := validateLiveGapEvidence(statistics, expected, start, end, 100); err == nil {
		t.Fatal("WebSocket gap was accepted")
	}
	end.WebSocketGaps["a"] = 10
	statistics.Gaps = 0
	if err := validateLiveGapEvidence(statistics, expected, start, end, 101); err == nil {
		t.Fatal("missing live packet without a gap was accepted")
	}
}

func TestClickHouseOutageNeedsNewDropAndUniqueRecoveryWrite(t *testing.T) {
	pre := []counterSnapshot{{SessionID: "a", Received: 100, Written: 100, Dropped: 0}}
	outage := []counterSnapshot{{SessionID: "a", Received: 150, Written: 100, Dropped: 50}}
	recovered := []counterSnapshot{{SessionID: "a", Received: 170, Written: 120, Dropped: 50}}
	if err := validateOutageRecovery(pre, outage, recovered, 1); err != nil {
		t.Fatalf("valid outage/recovery rejected: %v", err)
	}
	if err := validateOutageRecovery(pre, pre, recovered, 1); err == nil {
		t.Fatal("outage without a new drop delta was accepted")
	}
	if err := validateOutageRecovery(pre, outage, outage, 1); err == nil {
		t.Fatal("recovery without new Written packets was accepted")
	}
	if err := validateOutageRecovery(pre, outage, recovered, 0); err == nil {
		t.Fatal("recovery without query-visible packets was accepted")
	}
}
