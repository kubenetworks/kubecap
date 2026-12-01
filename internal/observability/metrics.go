// Package observability contains the metrics and audit boundaries shared by the
// capture platform. Metric labels deliberately exclude identities, bearer
// tokens, packet contents, and request headers.
package observability

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics owns the platform collectors. Use a private registry in tests and the
// process registry in production; collectors are registered exactly once per
// NewMetrics call.
type Metrics struct {
	activeCaptures     *prometheus.GaugeVec
	packetsReceived    *prometheus.CounterVec
	packetsWritten     prometheus.Counter
	packetsDropped     *prometheus.CounterVec
	ingestReceived     prometheus.Counter
	ingestDropped      *prometheus.CounterVec
	queueDepth         *prometheus.GaugeVec
	clickHouseBatch    prometheus.Histogram
	clickHouseLatency  prometheus.Histogram
	agentReconnects    *prometheus.CounterVec
	agentFallback      *prometheus.CounterVec
	tcpdumpExits       *prometheus.CounterVec
	reassemblyMemory   prometheus.Gauge
	reassemblyLimits   *prometheus.CounterVec
	webSocketQueue     *prometheus.GaugeVec
	webSocketGaps      *prometheus.CounterVec
	tokenReviewDenials prometheus.Counter
	sarDenials         prometheus.Counter
}

func NewMetrics(registerer prometheus.Registerer) *Metrics {
	if registerer == nil {
		registerer = prometheus.NewRegistry()
	}
	factory := promauto.With(registerer)
	metrics := &Metrics{
		activeCaptures: factory.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "kubecap", Name: "active_captures", Help: "Active captures by workload kind and capture mode.",
		}, []string{"kind", "mode"}),
		packetsReceived: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "packets_received_total", Help: "Packets received from Agents by capture mode.",
		}, []string{"mode"}),
		packetsWritten: factory.NewCounter(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "packets_written_total", Help: "Packets confirmed written to ClickHouse.",
		}),
		packetsDropped: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "packets_dropped_total", Help: "Packets dropped by loss category.",
		}, []string{"reason"}),
		ingestReceived: factory.NewCounter(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "ingest_received_total", Help: "Packets independently observed entering ingestion.",
		}),
		ingestDropped: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "ingest_dropped_total", Help: "Packets dropped within ingestion by loss category.",
		}, []string{"reason"}),
		queueDepth: factory.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "kubecap", Name: "ingest_queue_depth", Help: "Current ingestion queue depth by Session UUID.",
		}, []string{"session"}),
		clickHouseBatch: factory.NewHistogram(prometheus.HistogramOpts{
			Namespace: "kubecap", Name: "clickhouse_batch_size", Help: "Records in ClickHouse write batches.", Buckets: []float64{1, 10, 100, 500, 1000, 5000, 10000},
		}),
		clickHouseLatency: factory.NewHistogram(prometheus.HistogramOpts{
			Namespace: "kubecap", Name: "clickhouse_write_latency_seconds", Help: "ClickHouse batch write latency.", Buckets: prometheus.DefBuckets,
		}),
		agentReconnects: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "agent_reconnects_total", Help: "Agent reconnects by bounded reason.",
		}, []string{"reason"}),
		agentFallback: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "agent_fallback_total", Help: "Agent capture-mode fallbacks by bounded reason.",
		}, []string{"reason"}),
		tcpdumpExits: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "tcpdump_exits_total", Help: "Unexpected tcpdump exits by bounded reason.",
		}, []string{"reason"}),
		reassemblyMemory: factory.NewGauge(prometheus.GaugeOpts{
			Namespace: "kubecap", Name: "reassembly_memory_bytes", Help: "Memory currently held by TCP reassembly.",
		}),
		reassemblyLimits: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "reassembly_limits_total", Help: "TCP reassembly limit events by bounded resource.",
		}, []string{"resource"}),
		webSocketQueue: factory.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "kubecap", Name: "websocket_client_queue", Help: "Current WebSocket queue depth by Session UUID.",
		}, []string{"session"}),
		webSocketGaps: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "websocket_gaps_total", Help: "WebSocket live-delivery gaps by Session UUID.",
		}, []string{"session"}),
		tokenReviewDenials: factory.NewCounter(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "tokenreview_denials_total", Help: "Failed or unauthenticated TokenReviews.",
		}),
		sarDenials: factory.NewCounter(prometheus.CounterOpts{
			Namespace: "kubecap", Name: "sar_denials_total", Help: "Denied or failed SubjectAccessReviews.",
		}),
	}
	metrics.packetsReceived.WithLabelValues("ebpf")
	for _, reason := range []string{"rate", "ring_buffer", "queue"} {
		metrics.packetsDropped.WithLabelValues(reason)
	}
	return metrics
}

func (m *Metrics) SetActiveCaptures(kind, mode string, value float64) {
	m.activeCaptures.WithLabelValues(oneOf(kind, "other", "Deployment", "StatefulSet"), oneOf(mode, "other", "ebpf", "libpcap", "auto")).Set(value)
}

func (m *Metrics) PacketsReceived(mode string, count float64) {
	m.packetsReceived.WithLabelValues(oneOf(mode, "other", "ebpf", "libpcap", "auto")).Add(count)
}

func (m *Metrics) AgentPackets(mode string, count uint64) {
	m.PacketsReceived(mode, float64(count))
}

func (m *Metrics) AgentDropped(reason string, count uint64) {
	m.PacketsDropped(reason, float64(count))
}

func (m *Metrics) PacketsWritten(count float64) { m.packetsWritten.Add(count) }

func (m *Metrics) IngestReceived(count uint64) { m.ingestReceived.Add(float64(count)) }

func (m *Metrics) IngestWritten(count uint64) { m.PacketsWritten(float64(count)) }

func (m *Metrics) PacketsDropped(reason string, count float64) {
	m.packetsDropped.WithLabelValues(oneOf(reason, "other", "rate", "ring_buffer", "queue", "write", "abandoned")).Add(count)
}

func (m *Metrics) IngestDropped(reason string, count uint64) {
	m.ingestDropped.WithLabelValues(oneOf(reason, "other", "queue", "write", "abandoned")).Add(float64(count))
}

func (m *Metrics) SetIngestQueueDepth(session string, depth int) {
	m.SetQueueDepth(session, float64(depth))
}

func (m *Metrics) SetQueueDepth(session string, depth float64) {
	m.queueDepth.WithLabelValues(safeSessionLabel(session)).Set(depth)
}

func (m *Metrics) ObserveClickHouseBatch(size int, elapsed time.Duration) {
	m.clickHouseBatch.Observe(float64(size))
	m.clickHouseLatency.Observe(elapsed.Seconds())
}

func (m *Metrics) AgentReconnect(reason string) {
	m.agentReconnects.WithLabelValues(oneOf(reason, "other", "stream-error", "closed", "timeout", "configuration")).Inc()
}

func (m *Metrics) AgentFallback(reason string) {
	m.agentFallback.WithLabelValues(oneOf(reason, "other", "btf", "kernel", "permission", "unavailable", "unsupported")).Inc()
}

func (m *Metrics) TCPDumpExit(reason string) {
	m.tcpdumpExits.WithLabelValues(oneOf(reason, "other", "unexpected", "timeout", "permission")).Inc()
}

func (m *Metrics) SetReassemblyMemory(bytes int64) { m.reassemblyMemory.Set(float64(bytes)) }

func (m *Metrics) ReassemblyLimit(resource string) {
	m.reassemblyLimits.WithLabelValues(oneOf(resource, "other", "connections", "memory", "flow")).Inc()
}

func (m *Metrics) SetWebSocketQueue(session string, depth float64) {
	label := safeSessionLabel(session)
	m.webSocketQueue.WithLabelValues(label).Set(depth)
	// Initialize a real zero baseline so absence of gaps is observable rather
	// than indistinguishable from a missing per-Session collector.
	m.webSocketGaps.WithLabelValues(label)
}

func (m *Metrics) WebSocketGap(session string) {
	m.webSocketGaps.WithLabelValues(safeSessionLabel(session)).Inc()
}

func (m *Metrics) TokenReviewDenied() { m.tokenReviewDenials.Inc() }
func (m *Metrics) SARDenied()         { m.sarDenials.Inc() }

func oneOf(value, fallback string, allowed ...string) string {
	for _, candidate := range allowed {
		if value == candidate {
			return value
		}
	}
	return fallback
}

func safeSessionLabel(session string) string {
	parsed, err := uuid.Parse(session)
	if err != nil {
		return "unknown"
	}
	return parsed.String()
}

// NewAdminHandler exposes metrics only on the separately configured admin
// listener; the authenticated application router intentionally has no /metrics.
func NewAdminHandler(gatherer prometheus.Gatherer) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(gatherer, promhttp.HandlerOpts{ErrorHandling: promhttp.HTTPErrorOnError}))
	return mux
}

// NewAdminServer configures a separate Pod-bound listener for Prometheus. The
// caller owns ListenAndServe and shutdown as part of the Server lifecycle.
func NewAdminServer(podIP string, port int, gatherer prometheus.Gatherer) (*http.Server, error) {
	if net.ParseIP(podIP) == nil {
		return nil, fmt.Errorf("pod IP must be a valid IP address")
	}
	return &http.Server{
		Addr: AdminAddress(podIP, port), Handler: NewAdminHandler(gatherer),
		ReadHeaderTimeout: 5 * time.Second,
	}, nil
}

// AdminAddress returns a Pod-scoped scrape address, including IPv6 brackets.
func AdminAddress(podIP string, port int) string {
	if port <= 0 || port > 65535 {
		port = 9090
	}
	return net.JoinHostPort(podIP, strconv.Itoa(port))
}
