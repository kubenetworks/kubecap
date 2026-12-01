package observability

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestMetricsCoverPlatformSignalsWithoutSensitiveLabels(t *testing.T) {
	registry := prometheus.NewPedanticRegistry()
	metrics := NewMetrics(registry)
	metrics.SetActiveCaptures("Deployment", "ebpf", 2)
	metrics.PacketsReceived("ebpf", 10)
	metrics.PacketsWritten(9)
	metrics.PacketsDropped("queue", 1)
	metrics.IngestReceived(10)
	metrics.IngestDropped("write", 1)
	metrics.SetQueueDepth("session-a", 4)
	metrics.ObserveClickHouseBatch(20, 150*time.Millisecond)
	metrics.AgentReconnect("stream-error")
	metrics.AgentFallback("raw-payload-secret")
	metrics.TCPDumpExit("unexpected")
	metrics.SetReassemblyMemory(1024)
	metrics.ReassemblyLimit("connections")
	metrics.SetWebSocketQueue("session-a", 3)
	metrics.WebSocketGap("session-a")
	metrics.TokenReviewDenied()
	metrics.SARDenied()

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	NewAdminHandler(registry).ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("metrics status=%d body=%s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	for _, name := range []string{
		"kubecap_active_captures", "kubecap_packets_received_total", "kubecap_packets_written_total",
		"kubecap_packets_dropped_total", "kubecap_ingest_received_total", "kubecap_ingest_dropped_total", "kubecap_ingest_queue_depth", "kubecap_clickhouse_batch_size",
		"kubecap_clickhouse_write_latency_seconds", "kubecap_agent_reconnects_total", "kubecap_agent_fallback_total",
		"kubecap_tcpdump_exits_total", "kubecap_reassembly_memory_bytes", "kubecap_reassembly_limits_total",
		"kubecap_websocket_client_queue", "kubecap_websocket_gaps_total", "kubecap_tokenreview_denials_total",
		"kubecap_sar_denials_total",
	} {
		if !strings.Contains(body, name) {
			t.Errorf("metric %s missing from:\n%s", name, body)
		}
	}
	if strings.Contains(body, "raw-payload-secret") || strings.Contains(body, "Bearer ") || strings.Contains(body, "token=") {
		t.Fatalf("sensitive metric label exposed: %s", body)
	}
}

func TestMetricsExposeZeroValuedAgentCountersBeforeTraffic(t *testing.T) {
	registry := prometheus.NewPedanticRegistry()
	NewMetrics(registry)
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kubecap_packets_received_total", "kubecap_packets_dropped_total"} {
		found := false
		for _, family := range families {
			if family.GetName() == name && len(family.Metric) > 0 {
				found = true
			}
		}
		if !found {
			t.Errorf("zero-valued metric %s is absent before traffic", name)
		}
	}
}

func TestAuditEventsAreStructuredAndExcludeSecrets(t *testing.T) {
	var output bytes.Buffer
	audit := NewAuditLogger(&output)
	audit.LoginFailure("alice", "shop")
	audit.PolicyChange("alice", "shop", "web", "update")
	audit.Export("alice", "shop", "session-a", 2, true)

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("audit lines=%d output=%s", len(lines), output.String())
	}
	for index, wantEvent := range []string{"login_failure", "policy_change", "export"} {
		var event map[string]any
		if err := json.Unmarshal([]byte(lines[index]), &event); err != nil {
			t.Fatalf("invalid structured audit: %v", err)
		}
		if event["event"] != wantEvent || event["identity"] != "alice" || event["namespace"] != "shop" {
			t.Errorf("audit event=%v", event)
		}
		for _, forbidden := range []string{"token", "payload", "headers", "Authorization", "Cookie"} {
			if _, exists := event[forbidden]; exists {
				t.Errorf("audit contains sensitive field %q: %v", forbidden, event)
			}
		}
	}
	if strings.Contains(output.String(), "raw-secret") || strings.Contains(output.String(), "Bearer") {
		t.Fatalf("audit leaked secrets: %s", output.String())
	}
}

func TestAdminServerBindsMetricsToPodAddress(t *testing.T) {
	registry := prometheus.NewRegistry()
	server, err := NewAdminServer("10.42.0.8", 9091, registry)
	if err != nil {
		t.Fatal(err)
	}
	if server.Addr != "10.42.0.8:9091" || server.Handler == nil || server.ReadHeaderTimeout != 5*time.Second {
		t.Fatalf("unsafe admin server: %#v", server)
	}
	rr := httptest.NewRecorder()
	server.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("admin metrics status=%d", rr.Code)
	}
}

func TestAdminServerRejectsMissingOrInvalidPodIP(t *testing.T) {
	for _, podIP := range []string{"", "not-an-ip", "10.42.0.999"} {
		server, err := NewAdminServer(podIP, 9090, prometheus.NewRegistry())
		if err == nil || server != nil {
			t.Errorf("NewAdminServer(%q) = %#v, %v; want nil server and non-nil error", podIP, server, err)
		}
	}
}

func TestAdminAddressUsesPodIPAndSeparatePort(t *testing.T) {
	if got := AdminAddress("10.42.0.8", 9090); got != "10.42.0.8:9090" {
		t.Fatalf("AdminAddress=%q", got)
	}
	if got := AdminAddress("fd00::8", 0); got != "[fd00::8]:9090" {
		t.Fatalf("IPv6 AdminAddress=%q", got)
	}
}
