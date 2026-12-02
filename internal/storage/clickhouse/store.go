package clickhouse

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/ClickHouse/clickhouse-go/v2/lib/proto"
	"github.com/kubenetworks/kubecap/internal/traffic"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

//go:embed schema.sql
var schema string

var (
	writeRetryBackoff = [...]time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond}
	acceptedRecords   = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubecap",
		Subsystem: "clickhouse",
		Name:      "accepted_records_total",
		Help:      "Records successfully accepted by ClickHouse, by table.",
	}, []string{"table"})
	writeCalls = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubecap", Subsystem: "clickhouse", Name: "write_calls_total",
		Help: "Logical non-empty ClickHouse batch write calls, by table.",
	}, []string{"table"})
	writeAttempts = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubecap", Subsystem: "clickhouse", Name: "write_attempts_total",
		Help: "Actual ClickHouse attempts including retries, by table and result.",
	}, []string{"table", "result"})
)

func RegisterMetrics(registerer prometheus.Registerer) error {
	acceptedRecords.WithLabelValues("packets")
	writeCalls.WithLabelValues("packets")
	for _, result := range []string{"success", "failure"} {
		writeAttempts.WithLabelValues("packets", result)
	}
	for _, collector := range []prometheus.Collector{acceptedRecords, writeCalls, writeAttempts} {
		if err := registerer.Register(collector); err != nil {
			return err
		}
	}
	return nil
}

type Config struct {
	Address, Database, Username, Password string
}

type Store struct {
	conn driver.Conn
}

func Open(config Config) (*Store, error) {
	conn, err := ch.Open(&ch.Options{
		Addr: []string{config.Address},
		Auth: ch.Auth{
			Database: config.Database,
			Username: config.Username,
			Password: config.Password,
		},
		DialTimeout: 10 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("open ClickHouse: %w", err)
	}
	return &Store{conn: conn}, nil
}

func (s *Store) Migrate(ctx context.Context, metadataTTL, rawTTL time.Duration) error {
	metadataHours, err := ttlHours(metadataTTL)
	if err != nil {
		return fmt.Errorf("metadata TTL: %w", err)
	}
	rawHours, err := ttlHours(rawTTL)
	if err != nil {
		return fmt.Errorf("raw TTL: %w", err)
	}

	ddl := strings.NewReplacer(
		"INTERVAL 168 HOUR", "INTERVAL "+strconv.FormatInt(metadataHours, 10)+" HOUR",
		"INTERVAL 24 HOUR", "INTERVAL "+strconv.FormatInt(rawHours, 10)+" HOUR",
	).Replace(schema)
	for _, statement := range strings.Split(ddl, ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		if err := s.conn.Exec(ctx, statement); err != nil {
			return fmt.Errorf("migrate schema: %w", err)
		}
	}
	alterations := []struct {
		table, timestamp string
		hours            int64
	}{
		{table: "packets", timestamp: "eventTime", hours: metadataHours},
		{table: "packet_payloads", timestamp: "eventTime", hours: rawHours},
		{table: "protocol_messages", timestamp: "messageTimestamp", hours: metadataHours},
	}
	for _, alteration := range alterations {
		statement := fmt.Sprintf("ALTER TABLE %s MODIFY TTL %s + INTERVAL %d HOUR DELETE",
			alteration.table, alteration.timestamp, alteration.hours)
		if err := s.conn.Exec(ctx, statement); err != nil {
			return fmt.Errorf("update %s TTL: %w", alteration.table, err)
		}
	}
	return nil
}

func ttlHours(ttl time.Duration) (int64, error) {
	if ttl <= 0 {
		return 0, fmt.Errorf("must be positive")
	}
	if ttl%time.Hour != 0 {
		return 0, fmt.Errorf("must be a whole number of hours")
	}
	return int64(ttl / time.Hour), nil
}

func (s *Store) Close() error {
	return s.conn.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.conn == nil {
		return fmt.Errorf("ClickHouse connection is unavailable")
	}
	return s.conn.Ping(ctx)
}

func (s *Store) WriteBatch(ctx context.Context, packets []traffic.PacketRecord, raw []traffic.RawPacket, messages []traffic.ProtocolMessage) error {
	if err := s.writePart(ctx, "packets", len(packets), func() error {
		return s.writePackets(ctx, packets)
	}); err != nil {
		return err
	}
	if err := s.writePart(ctx, "packet_payloads", len(raw), func() error {
		return s.writeRaw(ctx, raw)
	}); err != nil {
		return err
	}
	if err := s.writePart(ctx, "protocol_messages", len(messages), func() error {
		return s.writeMessages(ctx, messages)
	}); err != nil {
		return err
	}
	return nil
}

func (s *Store) writePart(ctx context.Context, table string, count int, write func() error) error {
	if count == 0 {
		return nil
	}
	writeCalls.WithLabelValues(table).Inc()
	attempt := func() error {
		err := write()
		result := "success"
		if err != nil {
			result = "failure"
		}
		writeAttempts.WithLabelValues(table, result).Inc()
		return err
	}
	if err := retryWrite(ctx, attempt, writeRetryBackoff[:]); err != nil {
		return err
	}
	acceptedRecords.WithLabelValues(table).Add(float64(count))
	return nil
}

func retryWrite(ctx context.Context, operation func() error, backoff []time.Duration) error {
	for attempt := 0; attempt <= len(backoff); attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := operation()
		if err == nil || !isTransient(err) || attempt == len(backoff) {
			return err
		}
		timer := time.NewTimer(backoff[attempt])
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
	panic("unreachable")
}

func isTransient(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return true
	}
	var exception *proto.Exception
	if errors.As(err, &exception) {
		switch exception.Code {
		case 159, 202, 203, 209, 210, 252, 319, 999:
			return true
		}
	}
	return false
}

func (s *Store) writePackets(ctx context.Context, records []traffic.PacketRecord) error {
	batch, err := s.conn.PrepareBatch(ctx, `INSERT INTO packets (
		eventTime, sessionID, generation, sequence, namespace, workloadKind,
		workloadName, podName, podUID, nodeName, linkType, direction,
		originalLength, capturedLength, ipVersion, srcIP, dstIP, srcPort,
		dstPort, transportProtocol, tcpFlags, layers, summary, detailsJSON, parseError
	)`)
	if err != nil {
		return fmt.Errorf("prepare packet batch: %w", err)
	}
	defer batch.Abort()

	eventTimes := make([]time.Time, len(records))
	sessionIDs := make([]string, len(records))
	generations := make([]uint64, len(records))
	sequences := make([]uint64, len(records))
	namespaces := make([]string, len(records))
	workloadKinds := make([]string, len(records))
	workloadNames := make([]string, len(records))
	podNames := make([]string, len(records))
	podUIDs := make([]string, len(records))
	nodeNames := make([]string, len(records))
	linkTypes := make([]uint16, len(records))
	directions := make([]string, len(records))
	originalLengths := make([]uint32, len(records))
	capturedLengths := make([]uint32, len(records))
	ipVersions := make([]uint8, len(records))
	srcIPs := make([]string, len(records))
	dstIPs := make([]string, len(records))
	srcPorts := make([]*uint16, len(records))
	dstPorts := make([]*uint16, len(records))
	transportProtocols := make([]string, len(records))
	tcpFlags := make([]*uint16, len(records))
	layers := make([][]string, len(records))
	summaries := make([]string, len(records))
	details := make([]string, len(records))
	parseErrors := make([]string, len(records))

	for i, record := range records {
		eventTimes[i] = record.Timestamp.UTC()
		sessionIDs[i] = record.Key.SessionID
		generations[i] = record.Key.Generation
		sequences[i] = record.Key.Sequence
		namespaces[i] = record.Metadata.Namespace
		workloadKinds[i] = record.Metadata.WorkloadKind
		workloadNames[i] = record.Metadata.WorkloadName
		podNames[i] = record.Metadata.PodName
		podUIDs[i] = record.Metadata.PodUID
		nodeNames[i] = record.Metadata.NodeName
		linkTypes[i] = record.LinkType
		directions[i] = record.Direction
		originalLengths[i] = record.OriginalLength
		capturedLengths[i] = record.CapturedLength
		ipVersions[i] = record.IPVersion
		srcIPs[i] = record.SrcIP
		dstIPs[i] = record.DstIP
		srcPorts[i] = record.SrcPort
		dstPorts[i] = record.DstPort
		transportProtocols[i] = record.TransportProtocol
		tcpFlags[i] = record.TCPFlags
		layers[i] = record.Layers
		summaries[i] = record.Summary
		details[i] = record.DetailsJSON
		parseErrors[i] = record.ParseError
	}
	if err := appendColumns(batch,
		eventTimes, sessionIDs, generations, sequences, namespaces, workloadKinds,
		workloadNames, podNames, podUIDs, nodeNames, linkTypes, directions,
		originalLengths, capturedLengths, ipVersions, srcIPs, dstIPs, srcPorts,
		dstPorts, transportProtocols, tcpFlags, layers, summaries, details, parseErrors,
	); err != nil {
		return fmt.Errorf("append packet batch: %w", err)
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("send packet batch: %w", err)
	}
	return nil
}

func (s *Store) writeRaw(ctx context.Context, records []traffic.RawPacket) error {
	batch, err := s.conn.PrepareBatch(ctx, `INSERT INTO packet_payloads (
		eventTime, sessionID, generation, sequence, linkType, rawPacket
	)`)
	if err != nil {
		return fmt.Errorf("prepare raw packet batch: %w", err)
	}
	defer batch.Abort()

	eventTimes := make([]time.Time, len(records))
	sessionIDs := make([]string, len(records))
	generations := make([]uint64, len(records))
	sequences := make([]uint64, len(records))
	linkTypes := make([]uint16, len(records))
	payloads := make([]string, len(records))
	for i, record := range records {
		eventTimes[i] = record.Timestamp.UTC()
		sessionIDs[i] = record.Key.SessionID
		generations[i] = record.Key.Generation
		sequences[i] = record.Key.Sequence
		linkTypes[i] = record.LinkType
		payloads[i] = string(record.Data)
	}
	if err := appendColumns(batch, eventTimes, sessionIDs, generations, sequences, linkTypes, payloads); err != nil {
		return fmt.Errorf("append raw packet batch: %w", err)
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("send raw packet batch: %w", err)
	}
	return nil
}

func (s *Store) writeMessages(ctx context.Context, records []traffic.ProtocolMessage) error {
	batch, err := s.conn.PrepareBatch(ctx, `INSERT INTO protocol_messages (`+messageColumns+`)`)
	if err != nil {
		return fmt.Errorf("prepare protocol message batch: %w", err)
	}
	defer batch.Abort()

	timestamps := make([]time.Time, len(records))
	sessionIDs := make([]string, len(records))
	generations := make([]uint64, len(records))
	sequences := make([]uint64, len(records))
	flowIDs := make([]uint64, len(records))
	messageSequences := make([]uint64, len(records))
	protocols := make([]string, len(records))
	directions := make([]string, len(records))
	requestSequences := make([]*uint64, len(records))
	methods := make([]string, len(records))
	targets := make([]string, len(records))
	httpStatuses := make([]*uint16, len(records))
	dnsQueries := make([]string, len(records))
	dnsTypes := make([]string, len(records))
	dnsResponseCodes := make([]string, len(records))
	latencies := make([]uint64, len(records))
	details := make([]string, len(records))
	packetSequences := make([][]uint64, len(records))
	for i, record := range records {
		timestamps[i] = record.Timestamp.UTC()
		sessionIDs[i] = record.Key.SessionID
		generations[i] = record.Key.Generation
		sequences[i] = record.Key.Sequence
		flowIDs[i] = record.FlowID
		messageSequences[i] = record.MessageSequence
		protocols[i] = record.Protocol
		directions[i] = record.Direction
		requestSequences[i] = record.RequestMessageSequence
		methods[i] = record.Method
		targets[i] = record.Target
		httpStatuses[i] = record.HTTPStatus
		dnsQueries[i] = record.DNSQuery
		dnsTypes[i] = record.DNSType
		dnsResponseCodes[i] = record.DNSResponseCode
		latencies[i] = uint64(record.Latency)
		details[i] = record.DetailsJSON
		packetSequences[i] = record.PacketSequences
	}
	if err := appendColumns(batch, timestamps, sessionIDs, generations, sequences, flowIDs,
		messageSequences, protocols, directions, requestSequences, methods, targets,
		httpStatuses, dnsQueries, dnsTypes, dnsResponseCodes, latencies, details, packetSequences,
	); err != nil {
		return fmt.Errorf("append protocol message batch: %w", err)
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("send protocol message batch: %w", err)
	}
	return nil
}

func appendColumns(batch driver.Batch, columns ...any) error {
	for i, column := range columns {
		if err := batch.Column(i).Append(column); err != nil {
			return fmt.Errorf("column %d: %w", i, err)
		}
	}
	return nil
}
