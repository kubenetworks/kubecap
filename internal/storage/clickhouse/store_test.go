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
		hours     int
	}{
		{0, "packets", 24},
		{1, "packet_payloads", 72},
		{2, "protocol_messages", 24},
	} {
		statement := conn.statements[test.statement]
		if !strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS "+test.table+" ") {
			t.Errorf("statement %d targets wrong table: %q", test.statement, statement)
		}
		ttl := fmt.Sprintf("TTL eventDate + INTERVAL %d HOUR DELETE", test.hours)
		if !strings.Contains(statement, ttl) {
			t.Errorf("%s CREATE lacks %q: %q", test.table, ttl, statement)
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
