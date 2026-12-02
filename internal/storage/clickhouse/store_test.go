package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/kubenetworks/kubecap/internal/traffic"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestRetryWriteRetriesTransientWithBoundedBackoff(t *testing.T) {
	attempts := 0
	started := time.Now()
	err := retryWrite(context.Background(), func() error {
		attempts++
		if attempts < 3 {
			return io.EOF
		}
		return nil
	}, []time.Duration{time.Millisecond, 2 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
	if elapsed := time.Since(started); elapsed < 3*time.Millisecond {
		t.Fatalf("backoff elapsed %v, want at least 3ms", elapsed)
	}

	attempts = 0
	err = retryWrite(context.Background(), func() error {
		attempts++
		return io.EOF
	}, []time.Duration{0, 0})
	if !errors.Is(err, io.EOF) || attempts != 3 {
		t.Fatalf("bounded retry error = %v, attempts = %d", err, attempts)
	}
}

func TestRetryWriteDoesNotRetryPermanentOrCancelledErrors(t *testing.T) {
	permanent := errors.New("invalid SQL")
	attempts := 0
	err := retryWrite(context.Background(), func() error {
		attempts++
		return permanent
	}, []time.Duration{time.Hour})
	if !errors.Is(err, permanent) || attempts != 1 {
		t.Fatalf("permanent error = %v, attempts = %d", err, attempts)
	}

	ctx, cancel := context.WithCancel(context.Background())
	attempts = 0
	err = retryWrite(ctx, func() error {
		attempts++
		cancel()
		return io.EOF
	}, []time.Duration{time.Hour})
	if !errors.Is(err, context.Canceled) || attempts != 1 {
		t.Fatalf("cancelled retry error = %v, attempts = %d", err, attempts)
	}
}

func TestRegisteredStorageMetricsExposeZeroBaseline(t *testing.T) {
	registry := prometheus.NewPedanticRegistry()
	if err := RegisterMetrics(registry); err != nil {
		t.Fatal(err)
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kubecap_clickhouse_accepted_records_total", "kubecap_clickhouse_write_calls_total", "kubecap_clickhouse_write_attempts_total"} {
		found := false
		for _, family := range families {
			if family.GetName() == name && len(family.Metric) > 0 {
				found = true
			}
		}
		if !found {
			t.Errorf("zero-valued metric %s is absent before writes", name)
		}
	}
}

func TestWritePartRecordsEveryRealAttemptAndRetry(t *testing.T) {
	oldBackoff := writeRetryBackoff
	writeRetryBackoff = [...]time.Duration{0, 0, 0, 0}
	defer func() { writeRetryBackoff = oldBackoff }()
	callsBefore := testutil.ToFloat64(writeCalls.WithLabelValues("packets"))
	attemptsBefore := testutil.ToFloat64(writeAttempts.WithLabelValues("packets", "success"))
	failuresBefore := testutil.ToFloat64(writeAttempts.WithLabelValues("packets", "failure"))
	store := &Store{}
	attempt := 0
	if err := store.writePart(context.Background(), "packets", 2, func() error {
		attempt++
		if attempt < 3 {
			return io.EOF
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(writeCalls.WithLabelValues("packets")) - callsBefore; got != 1 {
		t.Fatalf("write calls delta=%f, want 1", got)
	}
	if got := testutil.ToFloat64(writeAttempts.WithLabelValues("packets", "success")) - attemptsBefore; got != 1 {
		t.Fatalf("successful attempts delta=%f, want 1", got)
	}
	if got := testutil.ToFloat64(writeAttempts.WithLabelValues("packets", "failure")) - failuresBefore; got != 2 {
		t.Fatalf("failed attempts delta=%f, want 2 real retries", got)
	}
}

func TestMigrateRejectsInvalidTTL(t *testing.T) {
	store := &Store{}
	tests := []struct {
		name          string
		metadata, raw time.Duration
	}{
		{"zero metadata", 0, 24 * time.Hour},
		{"negative metadata", -time.Hour, 24 * time.Hour},
		{"fractional metadata", 90 * time.Minute, 24 * time.Hour},
		{"zero raw", 24 * time.Hour, 0},
		{"negative raw", 24 * time.Hour, -time.Hour},
		{"fractional raw", 24 * time.Hour, time.Hour + time.Minute},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := store.Migrate(context.Background(), test.metadata, test.raw); err == nil {
				t.Fatal("expected invalid TTL error")
			}
		})
	}
}

func TestMigrateCreatesConfiguredTTLBeforeAlter(t *testing.T) {
	conn := &recordingConn{}
	store := &Store{conn: conn}
	if err := store.Migrate(context.Background(), 24*time.Hour, 72*time.Hour); err != nil {
		t.Fatal(err)
	}
	if len(conn.statements) != 6 {
		t.Fatalf("statements = %d, want 6", len(conn.statements))
	}
	for _, test := range []struct {
		statement int
		table     string
		timestamp string
		hours     int
	}{
		{0, "packets", "eventTime", 24},
		{1, "packet_payloads", "eventTime", 72},
		{2, "protocol_messages", "messageTimestamp", 24},
	} {
		statement := conn.statements[test.statement]
		if !strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS "+test.table+" ") {
			t.Errorf("statement %d targets wrong table: %q", test.statement, statement)
		}
		ttl := fmt.Sprintf("TTL %s + INTERVAL %d HOUR DELETE", test.timestamp, test.hours)
		if !strings.Contains(statement, ttl) {
			t.Errorf("%s CREATE lacks %q: %q", test.table, ttl, statement)
		}
		if !strings.Contains(statement, "PARTITION BY eventDate") {
			t.Errorf("%s daily partition changed: %q", test.table, statement)
		}
		alter := conn.statements[test.statement+3]
		wantAlter := fmt.Sprintf("ALTER TABLE %s MODIFY TTL %s + INTERVAL %d HOUR DELETE", test.table, test.timestamp, test.hours)
		if alter != wantAlter {
			t.Errorf("%s ALTER=%q, want %q", test.table, alter, wantAlter)
		}
	}
}

type recordingConn struct {
	driver.Conn
	statements []string
	pingErr    error
}

func (c *recordingConn) Exec(_ context.Context, query string, _ ...any) error {
	c.statements = append(c.statements, query)
	return nil
}

func (c *recordingConn) Ping(context.Context) error { return c.pingErr }

func TestStorePingPropagatesReadinessFailure(t *testing.T) {
	failure := errors.New("ClickHouse unavailable")
	store := &Store{conn: &recordingConn{pingErr: failure}}
	if err := store.Ping(context.Background()); !errors.Is(err, failure) {
		t.Fatalf("Ping error=%v, want %v", err, failure)
	}
}

func TestRawExportRequiresNamespaceSessionAndOrderedRange(t *testing.T) {
	now := time.Now().UTC()
	valid := PacketFilter{Namespace: "shop", SessionID: "43a73dc0-5e2b-45e6-a81e-e44a70c47404", From: now, To: now.Add(time.Hour)}
	tests := []struct {
		name string
		edit func(*PacketFilter)
	}{
		{"namespace", func(f *PacketFilter) { f.Namespace = "" }},
		{"session", func(f *PacketFilter) { f.SessionID = "" }},
		{"from", func(f *PacketFilter) { f.From = time.Time{} }},
		{"to", func(f *PacketFilter) { f.To = time.Time{} }},
		{"equal range", func(f *PacketFilter) { f.To = f.From }},
		{"reverse range", func(f *PacketFilter) { f.To = f.From.Add(-time.Second) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			filter := valid
			test.edit(&filter)
			store := &Store{}
			if _, err := store.ExportCoverage(context.Background(), filter); err == nil {
				t.Fatal("ExportCoverage accepted invalid filter")
			}
			if err := store.StreamRaw(context.Background(), filter, func(traffic.RawPacket) error { return nil }); err == nil {
				t.Fatal("StreamRaw accepted invalid filter")
			}
			if err := store.StreamExport(context.Background(), filter, func(ExportRecord) error { return nil }); err == nil {
				t.Fatal("StreamExport accepted invalid filter")
			}
		})
	}
}

func TestRawExportRejectsPagination(t *testing.T) {
	now := time.Now().UTC()
	filter := PacketFilter{Namespace: "shop", SessionID: "43a73dc0-5e2b-45e6-a81e-e44a70c47404", From: now, To: now.Add(time.Hour)}
	filter.Cursor = &PacketCursor{EventTime: now, SessionID: filter.SessionID}
	if err := validateRawFilter(filter); err == nil {
		t.Fatal("cursor was accepted for export")
	}
	filter.Cursor = nil
	filter.Limit = 1
	if err := validateRawFilter(filter); err == nil {
		t.Fatal("limit was accepted for export")
	}
}

func TestPacketSummaryConditionIsParameterized(t *testing.T) {
	const summary = `%' OR 1=1 --`
	conditions, args := packetConditions(PacketFilter{Summary: summary})
	joined := strings.Join(conditions, " AND ")
	if !strings.Contains(joined, "positionCaseInsensitive(summary, {summary:String}) > 0") {
		t.Fatalf("summary predicate=%q", joined)
	}
	if strings.Contains(joined, summary) || len(args) != 1 {
		t.Fatalf("summary was not parameterized: conditions=%q args=%#v", joined, args)
	}
}

func TestMessageCanonicalOrderCoversEveryNonKeyColumn(t *testing.T) {
	keys := map[string]bool{"sessionID": true, "generation": true, "flowID": true, "messageSequence": true}
	for _, column := range strings.Split(messageColumns, ",") {
		column = strings.TrimSpace(column)
		if keys[column] {
			continue
		}
		if !strings.Contains(messageCanonicalOrder, column+" DESC") {
			t.Errorf("canonical message ordering omits %s: %s", column, messageCanonicalOrder)
		}
	}
}

func TestNormalizeLimit(t *testing.T) {
	tests := []struct {
		input, want int
	}{
		{-1, 1},
		{0, 100},
		{1, 1},
		{999, 999},
		{1000, 1000},
		{1001, 1000},
	}
	for _, test := range tests {
		if got := normalizeLimit(test.input); got != test.want {
			t.Errorf("normalizeLimit(%d) = %d, want %d", test.input, got, test.want)
		}
	}
}
